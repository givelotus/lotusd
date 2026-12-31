// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/v2_outputs.h>
#include <node/mining_pool.h>
#include <tinyformat.h>
#include <protocol.h>
#include <util/fs.h>
#include <hash.h>

#include <arith_uint256.h>
#include <base58.h>
#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <config.h>
#include <consensus/amount.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <httprpc.h>
#include <httpserver.h>
#include <logging.h>
#include <key.h>
#include <key_io.h>
#include <lotus_v2/header.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/transaction.h>
#include <lotus_v2/address.h>
#include <lotus_v2/output.h>
#include <node/context.h>
#include <node/kernel_notifications.h>
#include <node/miner.h>
#include <node/snapshot.h>
#include <policy/block/rtt.h>
#include <node/ui_interface.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <rpc/blockchain.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <addresstype.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <scheduler.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/asio/connect.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/signals2/connection.hpp>
#include <boost/test/unit_test.hpp>
#include <cmath>
#include <functional>
#include <set>
#include <fstream>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <future>
#include <limits>
#include <list>
#include <map>
#include <numeric>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace {

/** What a block pays a recipient beside others, all being paid. */
Amount Share(const lotus::v2::node::PoolUnpaid &unpaid,
             const lotus::v2::node::PoolPayee &payee, Amount reward) {
    uint64_t own = 0, all = 0;
    for (const auto &[holder, rounds] : unpaid.work) {
        uint64_t weight = 0;
        for (const auto &[round, round_weight] : rounds) {
            weight += round_weight;
        }
        const uint64_t eighth = (weight + 7) / 8;
        all += eighth;
        own += holder == payee ? eighth : 0;
    }
    return int64_t((arith_uint256{uint64_t(reward / SATOSHI)} *
                    arith_uint256{own} / arith_uint256{all})
                       .GetLow64()) *
           SATOSHI;
}

std::string NativeAddress(const CKey &key) {
    const auto pubkey = key.GetPubKey();
    return lotus::v2::EncodeKeyHashAddress(
        lotus::v2::AddressNetwork::REGTEST,
        lotus::v2::NativeKeyHash(std::span<const uint8_t, 32>(pubkey.data() + 1, 32)));
}

lotus::v2::Hash32 AddressRoot(const std::string &address) {
    std::string error;
    return lotus::v2::DecodeAddress(address, error)->BranchRoot();
}

bool OutputPaysAddress(const UniValue &output, const std::string &address) {
    return output.find_value("branch_root").get_str() ==
           uint256(Span<const uint8_t>(AddressRoot(address))).GetHex();
}

bool HashMeetsTarget(const BlockHash &pow_hash, const uint256 &target) {
    lotus::v2::Hash pow_bytes{};
    std::memcpy(pow_bytes.data(), pow_hash.begin(), 32);
    lotus::v2::Hash target_bytes{};
    std::memcpy(target_bytes.data(), target.begin(), 32);
    return lotus::v2::MeetsTarget(pow_bytes, target_bytes);
}

/**
 * Find a 64-bit nonce with the given 24-bit upper prefix whose V2 PoW hash
 * satisfies:
 *   - require_above_network_target == true:  network_target < hash <= share_target
 *   - require_above_network_target == false: hash <= network_target && hash <= share_target
 */
uint64_t FindShareNonce(CBlockHeader header, uint32_t nonce_prefix,
                        const uint256 &share_target,
                        const uint256 &network_target,
                        bool require_above_network_target,
                        uint64_t start_local_nonce = 1) {
    const uint64_t base = static_cast<uint64_t>(nonce_prefix) << 40;
    for (uint64_t local = start_local_nonce; local < start_local_nonce + 100000;
         ++local) {
        const uint64_t candidate = base | local;
        header.nNonce = candidate;
        const BlockHash h = header.GetHash();
        const bool meets_share = HashMeetsTarget(h, share_target);
        const bool meets_net = HashMeetsTarget(h, network_target);
        if (require_above_network_target) {
            if (meets_share && !meets_net) {
                return candidate;
            }
        } else {
            if (meets_share && meets_net) {
                return candidate;
            }
        }
    }
    BOOST_FAIL("Failed to find matching nonce in search range");
    return 0;
}

/**
 * Find a 64-bit nonce with the given 24-bit upper prefix whose V2 PoW hash
 * exceeds share_target (i.e. a high-hash invalid share).
 */
uint64_t FindHighHashNonce(CBlockHeader header, uint32_t nonce_prefix,
                           const uint256 &share_target,
                           uint64_t start_local_nonce = 1) {
    const uint64_t base = static_cast<uint64_t>(nonce_prefix) << 40;
    for (uint64_t local = start_local_nonce; local < start_local_nonce + 100000;
         ++local) {
        const uint64_t candidate = base | local;
        header.nNonce = candidate;
        const BlockHash h = header.GetHash();
        if (!HashMeetsTarget(h, share_target)) {
            return candidate;
        }
    }
    BOOST_FAIL("Failed to find high-hash nonce in search range");
    return 0;
}

} // namespace

namespace lotus::v2::node {
struct PoolDifficultyTest {
    static void RecordWork(MiningPoolManager &pool, PoolWorker &worker,
                           const uint256 &job_share_target, int64_t now_ms) {
        std::lock_guard<std::mutex> lock(pool.m_mutex);
        pool.RecordShareWorkLocked(worker, job_share_target, now_ms);
    }
    static void Adjust(MiningPoolManager &pool, PoolWorker &worker,
                       const uint256 &job_share_target,
                       const uint256 &network_target, int64_t now_ms,
                       const Consensus::Params &params) {
        std::lock_guard<std::mutex> lock(pool.m_mutex);
        pool.UpdateVarDiffLocked(worker, job_share_target, network_target,
                                 now_ms, params);
    }
    static double EstimateHashrate(MiningPoolManager &pool,
                                   const PoolWorker &worker, int64_t now_ms) {
        std::lock_guard<std::mutex> lock(pool.m_mutex);
        return pool.EstimateWorkerHashrateLocked(worker, now_ms);
    }
    static void AddWorker(MiningPoolManager &pool, PoolWorker worker) {
        std::lock_guard<std::mutex> lock(pool.m_mutex);
        pool.m_workers.emplace(worker.worker_id, std::move(worker));
    }
};
} // namespace lotus::v2::node

struct MiningPoolTestSetup : TestChain100Setup {
    MiningPoolTestSetup() {
        LetRealTimeTargetPass();
        m_node.args->ForceSetArg("-pooladdress", NativeAddress(coinbaseKey));
        auto pool = std::make_shared<node::MiningPoolManager>();
        pool->Configure(*m_node.args, GetConfig(),
                        node::PoolUnpaidPath(*m_node.args));
        std::atomic_store(&m_node.mining_pool, std::move(pool));
    }
    ~MiningPoolTestSetup() { node::StopMiningPool(m_node); }

    /**
     * Move the clock to where the real time target no longer constrains a
     * block on the tip. The pool runs with the target on, as it ships: a
     * block found at nBits seconds after its parent is held, so a test
     * that wants its block at once lets time pass since the last block
     * first. (1500 seconds: the longest window, 17 blocks, stops
     * constraining a regtest block after 1468.)
     */
    static void LetRealTimeTargetPass() { SetMockTime(GetTime() + 1500); }
};

BOOST_FIXTURE_TEST_SUITE(mining_pool_tests, MiningPoolTestSetup)

BOOST_AUTO_TEST_CASE(operator_commission_exact_percent_parser) {
    using Pool = node::MiningPoolManager;
    for (const auto &[text, bps] : std::vector<std::pair<std::string, int>>{
        {"0", 0}, {"0.00", 0}, {"0.01", 1}, {"1.2", 120}, {"1.25", 125},
        {"99.99", 9999}, {"100", 10000}, {"100.00", 10000}})
        BOOST_CHECK_EQUAL(Pool::ParseOperatorFeePercent(text), bps);
    for (const auto *text : {"", "-1", "100.01", "101", "nan", "1e1", "+1",
                             ".5", "1.", "0.001", "1.2.3", "1%", " 1", "1 "})
        BOOST_CHECK_THROW(Pool::ParseOperatorFeePercent(text), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(operator_commission_integer_rounding) {
    using Pool = node::MiningPoolManager;
    for (const uint16_t bps : {0, 1, 125, 9999, 10000}) {
        for (const int64_t amount : {0LL, 1LL, 79LL, 80LL, 9999LL, 10000LL,
                                    10001LL, 5000000000LL}) {
            const auto fee = Pool::OperatorCommission(amount * SATOSHI, bps);
            BOOST_CHECK_EQUAL(fee / SATOSHI, (amount * bps) / 10000);
            BOOST_CHECK(fee >= Amount::zero());
            BOOST_CHECK(fee <= amount * SATOSHI);
            BOOST_CHECK_EQUAL(((amount * SATOSHI - fee) + fee) / SATOSHI, amount);
        }
    }
    const int64_t huge = std::numeric_limits<int64_t>::max();
    BOOST_CHECK_EQUAL(Pool::OperatorCommission(huge * SATOSHI, 10000) / SATOSHI, huge);
    BOOST_CHECK_THROW(Pool::OperatorCommission(-SATOSHI, 100), std::invalid_argument);
    BOOST_CHECK_THROW(Pool::OperatorCommission(SATOSHI, 10001), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(operator_commission_jobs_conserve_and_freeze) {
    const Config &config = GetConfig();
    CKey worker_key;
    worker_key.MakeNewKey(true);
    const auto worker_address = NativeAddress(worker_key);
    const auto operator_address = NativeAddress(coinbaseKey);
    for (const auto &[percent, bps] : std::vector<std::pair<std::string, int>>{
            {"0", 0}, {"0.01", 1}, {"1.25", 125}, {"100", 10000}}) {
        ArgsManager args;
        args.ForceSetArg("-pooladdress", operator_address);
        args.ForceSetArg("-poolfeepercent", percent);
        node::MiningPoolManager pool;
        pool.Configure(args, config);
        lotus::v2::node::PoolJob cached;
        const auto job = pool.GetMiningJobJSON(config, m_node, worker_address, &cached);
        BOOST_CHECK_EQUAL(job.find_value("operator_fee_bps").getInt<int>(), bps);
        const auto fee = node::MiningPoolManager::OperatorCommission(cached.block_reward, bps);
        BOOST_CHECK_EQUAL(cached.operator_commission / SATOSHI, fee / SATOSHI);
        BOOST_CHECK_EQUAL(cached.worker_reward / SATOSHI,
                          (cached.block_reward - fee) / SATOSHI);
        Amount total = Amount::zero(), worker_paid = Amount::zero(), operator_paid = Amount::zero();
        for (const auto &output : cached.coinbase_tx->vout) {
            BOOST_CHECK(!output.IsLegacy());
            total += output.nValue;
            if (output.vBranches == std::vector<lotus::v2::Hash32>{AddressRoot(worker_address)})
                worker_paid += output.nValue;
            else if (output.vBranches == std::vector<lotus::v2::Hash32>{AddressRoot(operator_address)})
                operator_paid += output.nValue;
            else BOOST_FAIL("Unexpected recipient");
        }
        BOOST_CHECK(total == cached.block_reward);
        BOOST_CHECK(operator_paid == fee);
        BOOST_CHECK(worker_paid == cached.worker_reward);
        const auto wire_before = EncodeHexTx(*cached.coinbase_tx);
        args.ForceSetArg("-poolfeepercent", "50");
        BOOST_CHECK_THROW(pool.Configure(args, config), std::logic_error);
        BOOST_CHECK_EQUAL(pool.GetPoolInfoJSON().find_value("operator_fee_bps").getInt<int>(), bps);
        BOOST_CHECK_EQUAL(EncodeHexTx(*cached.coinbase_tx), wire_before);
    }
    for (const auto &address : {std::string(), std::string("invalid"),
             EncodeDestination(PKHash(coinbaseKey.GetPubKey()), config)}) {
        ArgsManager args;
        args.ForceSetArg("-poolfeepercent", "1.25");
        args.ForceSetArg("-pooladdress", address);
        node::MiningPoolManager pool;
        pool.Configure(args, config);
        BOOST_CHECK(!pool.GetPoolInfoJSON().find_value("payout_ready").get_bool());
        BOOST_CHECK_THROW(pool.GetMiningJobJSON(config, m_node, worker_address), std::runtime_error);
    }
    for (const auto *invalid : {"-1", "100.01", "1.234", "NaN"}) {
        ArgsManager args;
        args.ForceSetArg("-poolfeepercent", invalid);
        node::MiningPoolManager pool;
        BOOST_CHECK_THROW(pool.Configure(args, config), std::invalid_argument);
    }
}

BOOST_AUTO_TEST_CASE(operator_commission_preserves_multi_worker_remainder) {
    const Config &config = GetConfig();
    ArgsManager args;
    const auto operator_address = NativeAddress(coinbaseKey);
    args.ForceSetArg("-pooladdress", operator_address);
    args.ForceSetArg("-poolfeepercent", "1.25");
    node::MiningPoolManager pool;
    pool.Configure(args, config);
    CKey a, b;
    a.MakeNewKey(true);
    b.MakeNewKey(true);
    const auto address_a = NativeAddress(a), address_b = NativeAddress(b);
    for (const auto &[address, count] :
         std::vector<std::pair<std::string, int>>{{address_a, 3}, {address_b, 1}}) {
        lotus::v2::node::PoolJob cached;
        lotus::v2::node::PoolWorker worker;
        pool.GetMiningJobJSON(config, m_node, address, &cached, &worker);
        uint64_t cursor = 1;
        for (int i = 0; i < count; ++i) {
            pool.SetWorkerShareTarget(address, worker.share_target, config);
            const auto nonce = FindShareNonce(cached.header_134, worker.nonce_prefix,
                worker.share_target, cached.network_target, true, cursor);
            cursor = (nonce & 0xFFFFFFFFFFULL) + 1;
            const auto result = pool.SubmitShare(config, m_node, cached.job_id,
                                                address, std::nullopt, nonce);
            BOOST_REQUIRE(result.accepted);
            BOOST_CHECK(!result.block_found);
        }
    }
    lotus::v2::node::PoolJob final_job;
    pool.GetMiningJobJSON(config, m_node, address_a, &final_job);
    Amount paid_a = Amount::zero(), paid_b = Amount::zero(), paid_operator = Amount::zero();
    for (const auto &output : final_job.coinbase_tx->vout) {
        const auto &root = output.vBranches.at(0);
        if (root == AddressRoot(address_a)) paid_a += output.nValue;
        else if (root == AddressRoot(address_b)) paid_b += output.nValue;
        else if (root == AddressRoot(operator_address)) paid_operator += output.nValue;
        else BOOST_FAIL("Unexpected recipient");
    }
    BOOST_CHECK(paid_operator == final_job.operator_commission);
    BOOST_CHECK(paid_a + paid_b == final_job.worker_reward);
    BOOST_CHECK(paid_a + paid_b + paid_operator == final_job.block_reward);
    // Three shares to one: the lesser worker gets a quarter of the reward
    // (an eighth of each one's work is rounded up), and the atoms the
    // division leaves go to the worker with the most work paid.
    BOOST_CHECK(paid_b == Share(pool.GetUnpaid().unpaid, AddressRoot(address_b),
                                final_job.worker_reward));
    BOOST_CHECK_CLOSE(double(paid_b / SATOSHI),
                      double(final_job.worker_reward / SATOSHI) / 4, 0.1);
    BOOST_CHECK(paid_a == final_job.worker_reward - paid_b);
}

BOOST_AUTO_TEST_CASE(native_payout_configuration_failclosed) {
    const Config &config = GetConfig();
    for (const auto &address : {std::string(), std::string("invalid"),
             EncodeDestination(PKHash(coinbaseKey.GetPubKey()), config),
             lotus::v2::EncodeAddress(lotus::v2::AddressNetwork::MAINNET, {})}) {
        ArgsManager args;
        args.ForceSetArg("-pooladdress", address);
        node::MiningPoolManager pool;
        pool.Configure(args, config);
        BOOST_CHECK(pool.IsEnabled());
        BOOST_CHECK(!pool.GetPoolInfoJSON().find_value("payout_ready").get_bool());
        BOOST_CHECK_THROW(pool.GetMiningJobJSON(config, m_node, "default"), std::runtime_error);
        BOOST_CHECK_EQUAL(pool.GetPoolInfoJSON().find_value("active_workers").getInt<int>(), 0);
    }
    auto pool = node::GetMiningPool(m_node);
    const auto job = pool->GetMiningJobJSON(config, m_node, "default");
    BOOST_CHECK_THROW(pool->Configure(*m_node.args, config), std::logic_error);
    for (const auto &invalid_worker : {
            EncodeDestination(PKHash(coinbaseKey.GetPubKey()), config),
            EncodeBase58Check(std::vector<uint8_t>(21, 0)),
            std::string("rxpi1broken"), std::string("xpi1broken"),
            std::string("RXPI1BROKEN"), std::string("rXpi1broken"), std::string("51")}) {
        BOOST_CHECK_THROW(pool->GetMiningJobJSON(config, m_node, invalid_worker), std::runtime_error);
    }
    BOOST_CHECK(OutputPaysAddress(job.find_value("coinbase_outputs")[0], NativeAddress(coinbaseKey)));
}

BOOST_AUTO_TEST_CASE(pool_unsigned_fields_and_spacing) {
    uint64_t n = 0;
    BOOST_REQUIRE(ParsePoolUint64(UniValue("0xffffffffffffffff"), n));
    BOOST_CHECK_EQUAL(n, UINT64_MAX);
    BOOST_CHECK(!ParsePoolUint64(UniValue("-1"), n));
    BOOST_CHECK(!ParsePoolUint64(UniValue(-1), n));
    BOOST_CHECK(!ParsePoolUint64(UniValue(1.5), n));
    auto pool = node::GetMiningPool(m_node);
    pool->SetTargetSpacingSec(86401);
    BOOST_CHECK_EQUAL(pool->GetPoolInfoJSON()
                          .find_value("target_spacing_sec").getInt<int>(), 86400);
}

BOOST_AUTO_TEST_CASE(rapid_share_target_floors) {
    using lotus::v2::node::PoolDifficultyTest;
    auto params = GetConfig().GetChainParams().GetConsensus();
    auto pool = node::GetMiningPool(m_node);
    pool->SetTargetSpacingSec(5);
    const arith_uint256 start = (UintToArith256(params.powLimit) / 10000) * 10000;
    for (bool regtest : {false, true}) {
        params.fPowNoRetargeting = regtest;
        lotus::v2::node::PoolWorker worker;
        worker.share_target = ArithToUint256(start);
        PoolDifficultyTest::Adjust(*pool, worker, worker.share_target,
                                   uint256::ONE, 1000, params);
        BOOST_CHECK(UintToArith256(worker.share_target) == start);
        const uint32_t percent = regtest ? 85 : 25;
        PoolDifficultyTest::Adjust(*pool, worker, worker.share_target,
                                   uint256::ONE, 1001, params);
        BOOST_CHECK(UintToArith256(worker.share_target) == start / 100 * percent);
        PoolDifficultyTest::Adjust(*pool, worker, worker.share_target,
                                   uint256::ONE, 1002, params);
        BOOST_CHECK(UintToArith256(worker.share_target) ==
                    start / 10000 * percent * percent);
    }
}

BOOST_AUTO_TEST_CASE(stale_job_shares_do_not_compound_or_pass_network_target) {
    using lotus::v2::node::PoolDifficultyTest;
    const auto main_chain = CreateChainParams(ArgsManager{}, ChainType::MAIN);
    const Consensus::Params &params = main_chain->GetConsensus();
    arith_uint256 bn_network_target;
    bn_network_target.SetCompact(main_chain->GenesisBlock().nBits);
    const uint256 network_target = ArithToUint256(bn_network_target);

    auto pool = node::GetMiningPool(m_node);
    pool->SetTargetSpacingSec(5);

    lotus::v2::node::PoolWorker worker;
    worker.share_target = params.powLimit;

    // 1. 17 rapid shares submitted against Job #1 (share_target == powLimit)
    // must not compound beyond one 4x step and must never pass network_target.
    for (int i = 0; i < 17; ++i) {
        ++worker.accepted_shares;
        PoolDifficultyTest::Adjust(*pool, worker, params.powLimit,
                                   network_target, 1000 + i, params);
    }
    const arith_uint256 expected_one_step =
        (UintToArith256(params.powLimit) / 100) * 25;
    BOOST_CHECK(UintToArith256(worker.share_target) >= bn_network_target);
    BOOST_CHECK(UintToArith256(worker.share_target) == expected_one_step);
    BOOST_CHECK(worker.recent_share_intervals_ms.empty());

    // 2. After tightening, a slow share at the new difficulty loosens cleanly
    // because stale fast intervals were cleared when share_target changed.
    PoolDifficultyTest::Adjust(*pool, worker, worker.share_target,
                               network_target, 1000 + 16 + 15000, params);
    BOOST_CHECK(UintToArith256(worker.share_target) > expected_one_step);
    BOOST_CHECK(worker.recent_share_intervals_ms.empty());

    // 3. Even when every share is mined at the worker's updated share_target,
    // vardiff floors at network_target (never harder than a block).
    for (int i = 0; i < 32; ++i) {
        ++worker.accepted_shares;
        PoolDifficultyTest::Adjust(*pool, worker, worker.share_target,
                                   network_target, 20000 + i, params);
    }
    BOOST_CHECK(UintToArith256(worker.share_target) == bn_network_target);
}

BOOST_AUTO_TEST_CASE(late_share_does_not_restart_the_current_difficulty_clock) {
    using lotus::v2::node::PoolDifficultyTest;
    auto params = GetConfig().GetChainParams().GetConsensus();
    auto pool = node::GetMiningPool(m_node);
    pool->SetTargetSpacingSec(5);
    lotus::v2::node::PoolWorker worker;
    const uint256 first = params.powLimit;
    worker.share_target = first;
    const auto adjust = [&](const uint256 &target, int64_t now) {
        PoolDifficultyTest::Adjust(*pool, worker, target, uint256::ONE, now, params);
    };
    adjust(first, 900);
    adjust(first, 1000);
    const uint256 current = worker.share_target;
    BOOST_REQUIRE(current != first);
    adjust(first, 5000);
    BOOST_CHECK_EQUAL(worker.last_share_time_ms, 5000);
    adjust(current, 5500);
    BOOST_CHECK(worker.share_target == current);
    BOOST_REQUIRE_EQUAL(worker.recent_share_intervals_ms.size(), 1U);
    BOOST_CHECK_EQUAL(worker.recent_share_intervals_ms.front(), 4500);
}

BOOST_AUTO_TEST_CASE(vardiff_resumes_when_network_target_loosens_above_worker_target) {
    using lotus::v2::node::PoolDifficultyTest;
    auto params = GetConfig().GetChainParams().GetConsensus();
    auto pool = node::GetMiningPool(m_node);
    pool->SetTargetSpacingSec(5);
    lotus::v2::node::PoolWorker worker;
    const arith_uint256 bn_pow = UintToArith256(params.powLimit);
    const uint256 tight_worker = ArithToUint256(bn_pow >> 4);
    const uint256 loosened_net = ArithToUint256(bn_pow >> 2);
    worker.share_target = tight_worker;

    // First slow share at the floored network target sets the clock and raises
    // worker.share_target to loosened_net.
    PoolDifficultyTest::Adjust(*pool, worker, loosened_net, loosened_net, 1000,
                               params);
    BOOST_CHECK(worker.share_target == loosened_net);

    // Second slow share (10s > 5s * 5/4) must loosen worker.share_target above
    // loosened_net rather than remaining stuck at tight_worker.
    PoolDifficultyTest::Adjust(*pool, worker, loosened_net, loosened_net, 11000,
                               params);
    BOOST_CHECK(UintToArith256(worker.share_target) >
                UintToArith256(loosened_net));
}

BOOST_AUTO_TEST_CASE(rapid_easy_shares_cannot_spoof_hashrate) {
    using lotus::v2::node::PoolDifficultyTest;
    const auto main_chain = CreateChainParams(ArgsManager{}, ChainType::MAIN);
    const Consensus::Params &params = main_chain->GetConsensus();
    arith_uint256 bn_network_target;
    bn_network_target.SetCompact(main_chain->GenesisBlock().nBits);
    const uint256 network_target = ArithToUint256(bn_network_target);

    auto pool = node::GetMiningPool(m_node);
    pool->SetTargetSpacingSec(5);

    lotus::v2::node::PoolWorker worker;
    worker.share_target = params.powLimit;

    // 17 offline shares mined at powLimit (~4.295 GH each, ~73 GH total)
    // submitted in 17 ms must not spoof ZH/s hashrate.
    for (int i = 0; i < 17; ++i) {
        ++worker.accepted_shares;
        PoolDifficultyTest::RecordWork(*pool, worker, params.powLimit, 1000 + i);
        PoolDifficultyTest::Adjust(*pool, worker, params.powLimit,
                                   network_target, 1000 + i, params);
    }
    const double hashrate =
        PoolDifficultyTest::EstimateHashrate(*pool, worker, 1016);
    const double pow_limit_hashes =
        std::ldexp(1.0, 256) / UintToArith256(params.powLimit).getdouble();
    // 17 shares at powLimit over at least the 5s minimum window = ~14.6 GH/s.
    BOOST_CHECK_GT(hashrate, 0.0);
    BOOST_CHECK_LE(hashrate, (17.0 * pow_limit_hashes) / 5.0 * 1.01);

    // Even if worker.share_target is forced to network_target, hashrate remains
    // grounded in the actual credited job.share_target work.
    worker.share_target = network_target;
    BOOST_CHECK_CLOSE(PoolDifficultyTest::EstimateHashrate(*pool, worker, 1016),
                      hashrate, 1e-9);
}

namespace {
double HashesOf(const uint256 &target) {
    return std::ldexp(1.0, 256) / UintToArith256(target).getdouble();
}

/** A target that takes this many hashes, to a part in 2^32 or so. */
uint256 TargetOf(double hashes) {
    arith_uint256 target;
    target.SetCompact(0x1d00ffff);
    const double factor = HashesOf(ArithToUint256(target)) / hashes;
    return ArithToUint256((target >> 32) *
                          arith_uint256(uint64_t(std::ldexp(factor, 32))));
}

/**
 * A miner of a steady rate on a mainnet pool of shares 5 seconds apart, with
 * the pool's own vardiff: every share takes the work its target asks for on
 * average, at random (the same each run), and each is found on a job of the
 * worker's target as it is then.
 */
struct SteadyMiner {
    using Pool = lotus::v2::node::PoolDifficultyTest;
    node::MiningPoolManager &pool;
    const std::unique_ptr<const CChainParams> chain{
        CreateChainParams(ArgsManager{}, ChainType::MAIN)};
    const double hashrate;
    std::mt19937_64 random;
    lotus::v2::node::PoolWorker worker;
    int64_t next_ms;

    SteadyMiner(node::MiningPoolManager &pool_in, double hashrate_in,
                uint64_t seed, int64_t start_ms)
        : pool(pool_in), hashrate(hashrate_in), random(seed),
          next_ms(start_ms) {
        worker.share_target = TargetOf(hashrate * 5);
        next_ms += Wait();
    }
    int64_t Wait() {
        const double u = double(random() >> 11) / std::ldexp(1.0, 53);
        return std::llround(-std::log1p(-u) * HashesOf(worker.share_target) /
                            hashrate * 1000);
    }
    /** Mine until then, and what the pool then says its rate is, of its own. */
    double MineUntil(int64_t now_ms) {
        while (next_ms <= now_ms) {
            const uint256 target = worker.share_target;
            Pool::RecordWork(pool, worker, target, next_ms);
            Pool::Adjust(pool, worker, target, TargetOf(1e18), next_ms,
                         chain->GetConsensus());
            next_ms += Wait();
        }
        return Pool::EstimateHashrate(pool, worker, now_ms) / hashrate;
    }
};
constexpr int64_t T0 = 1'800'000'003'217;
} // namespace

// One share left in a minute was divided by five seconds, and shares were
// divided by the time between the first and the last: a steady miner read 3.7
// times too fast on average, and over 5 times a seventh of the time.
BOOST_AUTO_TEST_CASE(hashrate_of_a_steady_miner) {
    auto pool = node::GetMiningPool(m_node);
    pool->SetTargetSpacingSec(5);
    double sum = 0;
    std::vector<double> seen;
    for (uint64_t seed = 0; seed < 100; ++seed) {
        SteadyMiner miner(*pool, 17e9, seed, T0);
        // Read at moments the shares have nothing to do with.
        for (int64_t s = 700; s < 2400; s += 7) {
            seen.push_back(miner.MineUntil(T0 + s * 1000));
            sum += seen.back();
        }
    }
    std::sort(seen.begin(), seen.end());
    const double mean = sum / seen.size();
    BOOST_TEST_MESSAGE(strprintf(
        "mean %.3f p5 %.3f p95 %.3f min %.3f max %.3f", mean,
        seen[seen.size() / 20], seen[seen.size() * 19 / 20], seen.front(),
        seen.back()));
    BOOST_CHECK_GT(mean, 0.95);
    BOOST_CHECK_LT(mean, 1.05);
    BOOST_CHECK_GT(seen[seen.size() / 20], 0.55);
    BOOST_CHECK_LT(seen[seen.size() * 19 / 20], 1.6);
    BOOST_CHECK_LT(seen.back(), 3.0);
}

BOOST_AUTO_TEST_CASE(hashrate_of_a_new_worker) {
    auto pool = node::GetMiningPool(m_node);
    pool->SetTargetSpacingSec(5);
    using lotus::v2::node::PoolDifficultyTest;
    // The first share starts the clock, and says nothing by itself.
    lotus::v2::node::PoolWorker worker;
    BOOST_CHECK_EQUAL(PoolDifficultyTest::EstimateHashrate(*pool, worker, T0),
                      0.0);
    const uint256 target = TargetOf(1e12);
    PoolDifficultyTest::RecordWork(*pool, worker, target, T0);
    BOOST_CHECK_EQUAL(
        PoolDifficultyTest::EstimateHashrate(*pool, worker, T0 + 1000), 0.0);
    PoolDifficultyTest::RecordWork(*pool, worker, target, T0 + 20'000);
    BOOST_CHECK_CLOSE(
        PoolDifficultyTest::EstimateHashrate(*pool, worker, T0 + 20'000),
        1e12 / 20, 1e-3);
    BOOST_CHECK_CLOSE(
        PoolDifficultyTest::EstimateHashrate(*pool, worker, T0 + 40'000),
        1e12 / 40, 1e-3);

    // It is right on average from then on, not only once the window is full.
    for (const int64_t after_ms : {10'000, 30'000, 120'000, 595'000}) {
        double sum = 0;
        constexpr int MINERS = 3000;
        for (uint64_t seed = 0; seed < MINERS; ++seed) {
            SteadyMiner miner(*pool, 17e9, seed, T0);
            sum += miner.MineUntil(miner.next_ms + after_ms);
        }
        BOOST_TEST_MESSAGE(strprintf("%d s: mean %.3f", after_ms / 1000,
                                     sum / MINERS));
        BOOST_CHECK_GT(sum / MINERS, 0.95);
        BOOST_CHECK_LT(sum / MINERS, 1.05);
    }
}

BOOST_AUTO_TEST_CASE(hashrate_of_a_rare_large_share_and_a_stopped_worker) {
    using lotus::v2::node::PoolDifficultyTest;
    auto pool = node::GetMiningPool(m_node);
    pool->SetTargetSpacingSec(5);
    const auto rate = [&](const lotus::v2::node::PoolWorker &worker,
                          int64_t now_ms) {
        return PoolDifficultyTest::EstimateHashrate(*pool, worker, now_ms);
    };
    lotus::v2::node::PoolWorker worker;
    const uint256 large = TargetOf(1e13);
    PoolDifficultyTest::RecordWork(*pool, worker, large, T0);
    const int64_t found = T0 + 3'600'000;
    PoolDifficultyTest::RecordWork(*pool, worker, large, found);
    // Over ten minutes, less the part of a period still to run.
    BOOST_CHECK_GE(rate(worker, found), 1e13 / 600 * 0.999);
    BOOST_CHECK_LE(rate(worker, found), 1e13 / 590 * 1.001);
    BOOST_CHECK_GT(rate(worker, found + 580'000), 0.0);
    BOOST_CHECK_LE(rate(worker, found + 580'000), 1e13 / 590 * 1.001);
    BOOST_CHECK_EQUAL(rate(worker, found + 600'000), 0.0);

    // A worker of 100 shares a second stops: the figure falls with no other
    // share to move it, and is nothing ten minutes on. Every share counts,
    // of the 60,000 in the window.
    lotus::v2::node::PoolWorker fast;
    const uint256 small = TargetOf(1e10);
    int64_t now = T0;
    for (; now < T0 + 700'000; now += 10) {
        PoolDifficultyTest::RecordWork(*pool, fast, small, now);
    }
    BOOST_CHECK_CLOSE(rate(fast, now), 1e12, 0.1);
    BOOST_CHECK_LE(fast.recent_work.size(),
                   size_t(lotus::v2::node::POOL_HASHRATE_PERIODS));
    double before = rate(fast, now);
    for (int64_t s = 30; s < 600; s += 30) {
        const double after = rate(fast, now + s * 1000);
        BOOST_CHECK_LT(after, before);
        BOOST_CHECK_CLOSE(after, 1e12 * (600 - s) / 600, 20.0 * 600 / (600 - s));
        before = after;
    }
    BOOST_CHECK_EQUAL(rate(fast, now + 600'000), 0.0);

    // The clock is set back an hour: the figure does not jump, and the next
    // share starts it again.
    BOOST_CHECK_LE(rate(fast, now - 3'600'000), 1e12 * 1.02);
    now -= 3'600'000;
    PoolDifficultyTest::RecordWork(*pool, fast, small, now);
    BOOST_CHECK_EQUAL(rate(fast, now), 0.0);
    PoolDifficultyTest::RecordWork(*pool, fast, small, now + 10'000);
    BOOST_CHECK_CLOSE(rate(fast, now + 10'000), 1e9, 1e-3);
}

// As many workers as the pool keeps, each with work in every period: the
// pool's figure is the sum of theirs at the moment it is read.
BOOST_AUTO_TEST_CASE(hashrate_of_many_workers) {
    using lotus::v2::node::PoolDifficultyTest;
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    pool->SetTargetSpacingSec(5);
    const int64_t start = GetTime() * 1000;
    const uint256 target = TargetOf(1e10);
    for (size_t i = 0; i < lotus::v2::node::POOL_MAX_WORKERS; ++i) {
        lotus::v2::node::PoolWorker worker;
        worker.worker_id = strprintf("sub:%d", i);
        worker.is_newsletter_subscriber = true;
        for (int64_t t = 0; t <= 600; t += 10) {
            PoolDifficultyTest::RecordWork(*pool, worker, target,
                                           start + t * 1000);
        }
        PoolDifficultyTest::AddWorker(*pool, std::move(worker));
    }
    const auto read = [&](const UniValue &stats, const char *name) {
        return stats.find_value(name).get_real();
    };
    double before = std::numeric_limits<double>::max();
    for (const int64_t after : {600, 700, 1000}) {
        SetMockTime(start / 1000 + after);
        const auto began = SteadyClock::now();
        const double total = read(pool->GetPoolInfoJSON(), "pool_hashrate");
        BOOST_TEST_MESSAGE(strprintf(
            "read in %d us",
            count_microseconds(std::chrono::duration_cast<
                               std::chrono::microseconds>(SteadyClock::now() -
                                                          began))));
        const UniValue one = pool->GetWorkerStatsJSON("sub:7");
        BOOST_CHECK_EQUAL(read(one, "pool_hashrate"), total);
        BOOST_CHECK_CLOSE(read(one, "estimated_hashrate") *
                              lotus::v2::node::POOL_MAX_WORKERS,
                          total, 1e-6);
        BOOST_CHECK_GT(total, 0.0);
        BOOST_CHECK_LT(total, before);
        before = total;
    }
    SetMockTime(start / 1000 + 1200);
    BOOST_CHECK_EQUAL(read(pool->GetPoolInfoJSON(), "pool_hashrate"), 0.0);
    pool->Reset();
}

BOOST_AUTO_TEST_CASE(job_generation_nonce_prefix_and_vardiff) {
    const Config &config = GetConfig();
    auto pool_ptr = node::GetMiningPool(m_node);
    auto &pool = *pool_ptr;
    pool.Reset();
    pool.Configure(*m_node.args, config);

    // 1. Generate jobs via RPC getminingjob for two distinct workers
    JSONRPCRequest req1;
    req1.context = &m_node;
    req1.strMethod = "getminingjob";
    req1.params = UniValue(UniValue::VARR);
    req1.params.push_back("worker_alpha");
    const UniValue job1 = tableRPC.execute(config, req1);

    JSONRPCRequest req2;
    req2.context = &m_node;
    req2.strMethod = "getminingjob";
    req2.params = UniValue(UniValue::VARR);
    req2.params.push_back("worker_beta");
    const UniValue job2 = tableRPC.execute(config, req2);

    BOOST_CHECK_EQUAL(job1.find_value("protocol").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(job1.find_value("height").getInt<int>(), 101);
    BOOST_CHECK_EQUAL(job1.find_value("header_hex").get_str().size(),
                      lotus::v2::HEADER_SIZE * 2);
    BOOST_CHECK_EQUAL(job1.find_value("chain_id").get_str().size(), 64U);
    BOOST_CHECK_EQUAL(job1.find_value("share_target").get_str().size(), 64U);
    BOOST_CHECK_EQUAL(job1.find_value("network_target").get_str().size(), 64U);

    // Verify SSE event formatting
    const std::string sse_frame =
        lotus::v2::node::MiningPoolManager::FormatSSEJobEvent(job1);
    BOOST_CHECK(sse_frame.rfind("event: job\ndata: ", 0) == 0);
    BOOST_CHECK(sse_frame.substr(sse_frame.size() - 2) == "\n\n");

    // 2. Verify unique 24-bit nonce_prefix assignment
    const uint32_t prefix1 =
        job1.find_value("nonce_prefix").getInt<uint32_t>();
    const uint32_t prefix2 =
        job2.find_value("nonce_prefix").getInt<uint32_t>();
    BOOST_CHECK_EQUAL(prefix1, 1U);
    BOOST_CHECK_EQUAL(prefix2, 2U);

    CBlockHeader hdr1;
    BOOST_REQUIRE(
        DecodeHexBlockHeader(hdr1, job1.find_value("header_hex").get_str()));
    const auto body = lotus::v2::BodyHash(GetActiveV2ChainId(), hdr1.ToV2Header());
    BOOST_CHECK_EQUAL(job1.find_value("body_hash").get_str(), HexStr(body));
    BOOST_CHECK_EQUAL(hdr1.nNonce, static_cast<uint64_t>(prefix1) << 40);

    // 3. Test automatic vardiff tightening on rapid share arrivals (< target_spacing)
    const uint64_t job1_id = job1.find_value("job_id_num").getInt<uint64_t>();
    const uint256 initial_target =
        Uint256FromNumericHex(job1.find_value("share_target").get_str());
    const uint256 net_target =
        Uint256FromNumericHex(job1.find_value("network_target").get_str());

    uint64_t local_cursor = 1;
    uint256 current_target = initial_target;
    for (int i = 0; i < 3; ++i) {
        const uint64_t share_nonce =
            FindShareNonce(hdr1, prefix1, current_target, net_target,
                           /*require_above_network_target=*/true, local_cursor);
        local_cursor = (share_nonce & 0xFFFFFFFFFFULL) + 1;
        auto res = pool.SubmitShare(config, m_node, job1_id, "worker_alpha",
                                    std::nullopt, share_nonce);
        BOOST_CHECK(res.accepted);
        BOOST_CHECK(!res.block_found);
        current_target = res.share_target;
    }

    // Because 3 shares arrived within 0ms (< 5000ms target spacing), vardiff
    // must have tightened (decreased) worker_alpha's share_target.
    BOOST_CHECK(UintToArith256(current_target) <
                UintToArith256(initial_target));
    const uint256 tightened_target = current_target;

    // 4. Advance mocktime by +30s (> 5s target spacing) and verify vardiff loosens
    // on a job issued at the worker's current (tightened) share_target.
    for (int i = 0; i < 4; ++i) {
        SetMockTime(GetTime() + 30);
        // Ensure current_target is above net_target or find any valid share
        const bool can_stay_above_net =
            UintToArith256(current_target) > UintToArith256(net_target);
        if (!can_stay_above_net) {
            pool.SetWorkerShareTarget("worker_alpha", initial_target, config);
            current_target = initial_target;
        }
        const UniValue slow_job = tableRPC.execute(config, req1);
        const uint64_t slow_job_id =
            slow_job.find_value("job_id_num").getInt<uint64_t>();
        CBlockHeader slow_hdr;
        BOOST_REQUIRE(DecodeHexBlockHeader(
            slow_hdr, slow_job.find_value("header_hex").get_str()));
        const uint64_t slow_nonce =
            FindShareNonce(slow_hdr, prefix1, current_target, net_target,
                           /*require_above_network_target=*/true, local_cursor);
        local_cursor = (slow_nonce & 0xFFFFFFFFFFULL) + 1;
        auto res = pool.SubmitShare(config, m_node, slow_job_id, "worker_alpha",
                                    std::nullopt, slow_nonce);
        BOOST_CHECK(res.accepted);
        current_target = res.share_target;
    }
    BOOST_CHECK(UintToArith256(current_target) >
                UintToArith256(tightened_target));
}

BOOST_AUTO_TEST_CASE(share_validation_accept_duplicate_and_high_hash) {
    const Config &config = GetConfig();
    auto pool_ptr = node::GetMiningPool(m_node);
    auto &pool = *pool_ptr;
    pool.Reset();
    pool.Configure(*m_node.args, config);

    const UniValue job =
        pool.GetMiningJobJSON(config, m_node, "validator_worker");
    const std::string job_id_str = job.find_value("job_id").get_str();
    const uint32_t prefix =
        job.find_value("nonce_prefix").getInt<uint32_t>();
    const uint256 share_target =
        Uint256FromNumericHex(job.find_value("share_target").get_str());
    const uint256 net_target =
        Uint256FromNumericHex(job.find_value("network_target").get_str());

    CBlockHeader hdr;
    BOOST_REQUIRE(
        DecodeHexBlockHeader(hdr, job.find_value("header_hex").get_str()));

    // 1. Valid share -> accepted
    const uint64_t valid_nonce =
        FindShareNonce(hdr, prefix, share_target, net_target,
                       /*require_above_network_target=*/true, 1);

    JSONRPCRequest submit_req;
    submit_req.context = &m_node;
    submit_req.strMethod = "submitminingshare";
    submit_req.params = UniValue(UniValue::VARR);
    submit_req.params.push_back(job_id_str);
    submit_req.params.push_back("validator_worker");
    submit_req.params.push_back(valid_nonce);

    const UniValue res_valid = tableRPC.execute(config, submit_req);
    BOOST_CHECK_EQUAL(res_valid.find_value("accepted").get_bool(), true);
    BOOST_CHECK_EQUAL(res_valid.find_value("accepted_shares").getInt<uint64_t>(),
                      1U);

    // 2. Duplicate share (same job_id + nonce) -> rejected with "duplicate-share"
    const UniValue res_dup = tableRPC.execute(config, submit_req);
    BOOST_CHECK_EQUAL(res_dup.find_value("accepted").get_bool(), false);
    BOOST_CHECK_EQUAL(res_dup.find_value("reason").get_str(),
                      "duplicate-share");
    BOOST_CHECK_EQUAL(res_dup.find_value("rejected_shares").getInt<uint64_t>(),
                      1U);

    // 3. High-hash share -> rejected with "high-hash". A share is judged
    // against the target of its job.
    const uint64_t high_hash_nonce =
        FindHighHashNonce(hdr, prefix, share_target, 5000);

    JSONRPCRequest high_req;
    high_req.context = &m_node;
    high_req.strMethod = "submitminingshare";
    high_req.params = UniValue(UniValue::VARR);
    high_req.params.push_back(job_id_str);
    high_req.params.push_back("validator_worker");
    high_req.params.push_back(high_hash_nonce);

    const UniValue res_high = tableRPC.execute(config, high_req);
    BOOST_CHECK_EQUAL(res_high.find_value("accepted").get_bool(), false);
    BOOST_CHECK_EQUAL(res_high.find_value("reason").get_str(), "high-hash");
    BOOST_CHECK_EQUAL(res_high.find_value("rejected_shares").getInt<uint64_t>(),
                      2U);

    // 4. Nonce prefix mismatch -> rejected with "nonce-prefix-mismatch"
    const uint64_t wrong_prefix_nonce =
        (static_cast<uint64_t>(prefix + 99) << 40) | 42ULL;
    JSONRPCRequest prefix_req;
    prefix_req.context = &m_node;
    prefix_req.strMethod = "submitminingshare";
    prefix_req.params = UniValue(UniValue::VARR);
    prefix_req.params.push_back(job_id_str);
    prefix_req.params.push_back("validator_worker");
    prefix_req.params.push_back(wrong_prefix_nonce);

    const UniValue res_prefix = tableRPC.execute(config, prefix_req);
    BOOST_CHECK_EQUAL(res_prefix.find_value("accepted").get_bool(), false);
    BOOST_CHECK_EQUAL(res_prefix.find_value("reason").get_str(),
                      "nonce-prefix-mismatch");
}

namespace {
using lotus::v2::node::PoolJob;
using lotus::v2::node::PoolWorker;

struct IssuedJob {
    PoolJob job;
    PoolWorker worker;
    //! The share target the job was handed out with.
    uint256 share_target;
};

IssuedJob Issue(node::MiningPoolManager &pool, const Config &config,
                node::NodeContext &node, const std::string &worker_id) {
    IssuedJob issued;
    const UniValue json = pool.GetMiningJobJSON(config, node, worker_id,
                                                &issued.job, &issued.worker);
    issued.share_target =
        Uint256FromNumericHex(json.find_value("share_target").get_str());
    return issued;
}

/** A nonce of the job's worker whose hash meets `easy`, but neither `hard`
 * nor the network target, with the job's time or `time`. */
uint64_t NonceBetween(const PoolJob &job, uint32_t prefix, const uint256 &easy,
                      const uint256 &hard, uint64_t &cursor,
                      std::optional<uint64_t> time = std::nullopt) {
    CBlockHeader header = job.header_134;
    if (time) header.SetBlockTime(*time);
    for (int tries = 0; tries < 1'000'000; ++tries) {
        header.nNonce = (uint64_t(prefix) << 40) | ++cursor;
        const BlockHash hash = header.GetHash();
        if (HashMeetsTarget(hash, easy) && !HashMeetsTarget(hash, hard) &&
            !HashMeetsTarget(hash, job.network_target)) {
            return header.nNonce;
        }
    }
    BOOST_FAIL("No nonce in range");
    return 0;
}

/** A share of the job that is not a block. */
uint64_t ShareNonce(const IssuedJob &it, uint32_t prefix, uint64_t &cursor,
                    std::optional<uint64_t> time = std::nullopt) {
    return NonceBetween(it.job, prefix, it.share_target, uint256::ZERO, cursor,
                        time);
}

uint64_t Stat(const UniValue &stats, const std::string &key) {
    return stats.find_value(key).getInt<uint64_t>();
}
} // namespace

// The pool used to keep 64 jobs for all its workers together, so a job was
// overwritten seconds after it was handed out once workers were many.
BOOST_AUTO_TEST_CASE(jobs_are_kept_by_age_and_by_worker) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();

    std::vector<IssuedJob> issued;
    for (int i = 0; i < 300; ++i) {
        issued.push_back(Issue(*pool, config, m_node, strprintf("rig_%d", i)));
    }
    SetMockTime(GetTime() + 60);
    for (const IssuedJob &it : issued) {
        uint64_t cursor = 0;
        const auto res = pool->SubmitShare(
            config, m_node, it.job.job_id, it.worker.worker_id, std::nullopt,
            ShareNonce(it, it.worker.nonce_prefix, cursor));
        BOOST_CHECK_EQUAL(res.reason, "accepted");
    }

    // A job is kept for two minutes after it was handed out...
    const IssuedJob old_job = Issue(*pool, config, m_node, "rig_0");
    SetMockTime(GetTime() + 121);
    uint64_t cursor = 0;
    BOOST_CHECK_EQUAL(
        pool->SubmitShare(config, m_node, old_job.job.job_id, "rig_0",
                          std::nullopt,
                          ShareNonce(old_job, old_job.worker.nonce_prefix,
                                     cursor))
            .reason,
        "job-not-found");

    // ...and so is every other job of its worker: rigs that share a worker's
    // name each mine on a job of their own.
    const IssuedJob proving = Issue(*pool, config, m_node, "rig_1");
    BOOST_REQUIRE(pool->SubmitShare(config, m_node, proving.job.job_id,
                                    "rig_1", std::nullopt,
                                    ShareNonce(proving,
                                               proving.worker.nonce_prefix,
                                               cursor))
                      .accepted);
    std::vector<IssuedJob> mine;
    for (int i = 0; i < 100; ++i) {
        mine.push_back(Issue(*pool, config, m_node, "rig_1"));
    }
    SetMockTime(GetTime() + 120);
    for (const IssuedJob &it : mine) {
        BOOST_CHECK_EQUAL(
            pool->SubmitShare(config, m_node, it.job.job_id, "rig_1",
                              std::nullopt,
                              ShareNonce(it, it.worker.nonce_prefix, cursor))
                .reason,
            "accepted");
    }

    // A job is its worker's alone.
    BOOST_CHECK_EQUAL(
        pool->SubmitShare(config, m_node, mine[2].job.job_id, "rig_2",
                          std::nullopt,
                          ShareNonce(mine[2], 0, cursor))
            .reason,
        "job-not-found");

    // Before its first share as well: after the pool starts, no worker has
    // one.
    std::vector<IssuedJob> rigs;
    for (int i = 0; i < 16; ++i) {
        rigs.push_back(Issue(*pool, config, m_node, "new_farm"));
    }
    for (const IssuedJob &it : rigs) {
        BOOST_CHECK_EQUAL(
            pool->SubmitShare(config, m_node, it.job.job_id, "new_farm",
                              std::nullopt,
                              ShareNonce(it, it.worker.nonce_prefix, cursor))
                .reason,
            "accepted");
    }
}

// A share in flight when the reply to an earlier one tightened the worker's
// target was rejected, though it met the target of its job.
BOOST_AUTO_TEST_CASE(a_share_is_judged_by_its_own_job) {
    const Config &config = GetConfig();
    const Consensus::Params &params = config.GetChainParams().GetConsensus();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();

    const IssuedJob it = Issue(*pool, config, m_node, "fast_rig");
    const uint32_t prefix = it.worker.nonce_prefix;
    uint64_t cursor = 0;
    uint256 target = it.share_target;
    for (int i = 0; i < 2; ++i) {
        const auto res = pool->SubmitShare(config, m_node, it.job.job_id,
                                           "fast_rig", std::nullopt,
                                           ShareNonce(it, prefix, cursor));
        BOOST_REQUIRE(res.accepted);
        target = res.share_target;
    }
    BOOST_REQUIRE(UintToArith256(target) <
                  UintToArith256(it.share_target));

    const auto weight_before = pool->GetUnpaid().unpaid.weight;
    const auto res = pool->SubmitShare(
        config, m_node, it.job.job_id, "fast_rig", std::nullopt,
        NonceBetween(it.job, prefix, it.share_target, target, cursor));
    BOOST_CHECK_EQUAL(res.reason, "accepted");
    // It weighs what its job's target says.
    const arith_uint256 unit = UintToArith256(it.share_target) >> 16;
    BOOST_CHECK_EQUAL(pool->GetUnpaid().unpaid.weight - weight_before,
                      (UintToArith256(params.powLimit) / unit).GetLow64());
}

// A worker whose target was tightened past the network's lost the blocks it
// found: they were rejected as high-hash before they were looked at.
BOOST_AUTO_TEST_CASE(a_block_is_always_a_share) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    pool->SetWorkerShareTarget("big_rig", uint256::ONE, config);
    const IssuedJob it = Issue(*pool, config, m_node, "big_rig");
    BOOST_CHECK(it.share_target == it.job.network_target);
    BOOST_CHECK(it.worker.share_target == it.share_target);

    const uint64_t nonce =
        FindShareNonce(it.job.header_134, it.worker.nonce_prefix,
                       it.job.network_target, it.job.network_target,
                       /*require_above_network_target=*/false);
    const auto res = pool->SubmitShare(config, m_node, it.job.job_id,
                                       "big_rig", std::nullopt, nonce);
    BOOST_CHECK_EQUAL(res.reason, "accepted");
    BOOST_CHECK(UintToArith256(res.share_target) >= UintToArith256(it.share_target));
    BOOST_CHECK(res.block_found);
}

// Jobs built from the same template and unpaid shares had the same header,
// and duplicates were found only within a job: one hash could be credited
// again on every new job, under every worker name. Now no two jobs have the
// same header, so a share is work for its own job alone.
BOOST_AUTO_TEST_CASE(a_hash_is_credited_once) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();

    const IssuedJob a = Issue(*pool, config, m_node, "rig_a");
    const IssuedJob a2 = Issue(*pool, config, m_node, "rig_a");
    const IssuedJob b = Issue(*pool, config, m_node, "rig_b");
    for (const IssuedJob *other : {&a2, &b}) {
        CBlockHeader x = a.job.header_134, y = other->job.header_134;
        x.nNonce = y.nNonce = 0;
        BOOST_CHECK(x.GetHash() != y.GetHash());
    }

    // An unprefixed nonce, the time rolled forward, sent again.
    const uint64_t time = a2.job.header_134.GetBlockTime() + 7;
    uint64_t cursor = 0;
    const uint64_t nonce = ShareNonce(a2, 0, cursor, time);
    BOOST_CHECK_EQUAL(pool->SubmitShare(config, m_node, a2.job.job_id,
                                        "rig_a", time, nonce)
                          .reason,
                      "accepted");
    const auto weight = pool->GetUnpaid().unpaid.weight;
    BOOST_CHECK_EQUAL(pool->SubmitShare(config, m_node, a2.job.job_id,
                                        "rig_a", time, nonce)
                          .reason,
                      "duplicate-share");
    BOOST_CHECK_EQUAL(pool->GetUnpaid().unpaid.weight, weight);

    // Nor once the job it was found on is forgotten: a job handed out
    // later has a later time than the share's.
    SetMockTime(GetTime() + 125);
    const IssuedJob later = Issue(*pool, config, m_node, "rig_b");
    BOOST_CHECK_EQUAL(pool->SubmitShare(config, m_node, later.job.job_id,
                                        "rig_b", time, nonce)
                          .reason,
                      "time-out-of-range");
}

// A share's time was taken as sent, any 64-bit value.
BOOST_AUTO_TEST_CASE(a_share_time_rolls_forward_a_minute_at_most) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    const IssuedJob it = Issue(*pool, config, m_node, "rig");
    const uint64_t job_time = it.job.header_134.GetBlockTime();
    uint64_t cursor = 0;
    for (const uint64_t time :
         {uint64_t{0}, job_time - 1, job_time + 61,
          std::numeric_limits<uint64_t>::max()}) {
        BOOST_CHECK_EQUAL(
            pool->SubmitShare(
                    config, m_node, it.job.job_id, "rig", time,
                    ShareNonce(it, it.worker.nonce_prefix, cursor, time))
                .reason,
            "time-out-of-range");
    }
    for (const uint64_t time : {job_time, job_time + 60}) {
        BOOST_CHECK_EQUAL(
            pool->SubmitShare(
                    config, m_node, it.job.job_id, "rig", time,
                    ShareNonce(it, it.worker.nonce_prefix, cursor, time))
                .reason,
            "accepted");
    }
}

// A share made a worker for any id it named, before its job was looked up,
// and worker ids had no limit of number or length.
BOOST_AUTO_TEST_CASE(workers_are_bounded) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    for (int i = 0; i < 100; ++i) {
        const auto res =
            pool->SubmitShare(config, m_node, i, strprintf("sub:%0200d", i),
                              std::nullopt, 0);
        BOOST_CHECK_EQUAL(res.reason, "job-not-found");
    }
    BOOST_CHECK_EQUAL(Stat(pool->GetPoolInfoJSON(), "active_workers"), 0U);
    BOOST_CHECK_EQUAL(Stat(pool->GetPoolInfoJSON(), "total_rejected_shares"),
                      100U);
    BOOST_CHECK_THROW(
        pool->GetMiningJobJSON(config, m_node, "sub:" + std::string(125, 'x')),
        std::runtime_error);
    for (size_t i = 0; i < 16384 + 10; ++i) {
        Issue(*pool, config, m_node, strprintf("rig_%u", i));
    }
    BOOST_CHECK_EQUAL(Stat(pool->GetPoolInfoJSON(), "active_workers"),
                      16384U);
}

// Shares for a job on a parent that is no longer the tip were credited.
BOOST_AUTO_TEST_CASE(a_share_on_an_old_tip_is_not_credited) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    const IssuedJob it = Issue(*pool, config, m_node, "rig");
    CreateAndProcessBlock({}, CScript() << OP_TRUE);
    // The pool looks at the tip each second.
    pool->ReleaseHeldBlock(m_node);
    uint64_t cursor = 0;
    BOOST_CHECK_EQUAL(
        pool->SubmitShare(config, m_node, it.job.job_id, "rig", std::nullopt,
                          ShareNonce(it, it.worker.nonce_prefix, cursor))
            .reason,
        "job-not-found");
}

// Every worker id the pool had seen since it started counted as active,
// with its last hash rate, for ever.
BOOST_AUTO_TEST_CASE(idle_workers_are_forgotten_and_keep_their_unpaid_work) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    CKey key;
    key.MakeNewKey(true);
    const std::string address = NativeAddress(key);
    const auto last_share = [&](const std::string &id) {
        return pool->GetWorkerStatsJSON(id).find_value("last_share_time");
    };
    for (const std::string &id : {address, address + ".rig"}) {
        BOOST_CHECK(last_share(id).isNull());
        const IssuedJob it = Issue(*pool, config, m_node, id);
        BOOST_CHECK(last_share(id).isNull());
        uint64_t cursor = 0;
        for (int i = 0; i < 2; ++i) {
            SetMockTime(GetTime() + 5);
            BOOST_REQUIRE(pool->SubmitShare(config, m_node, it.job.job_id, id,
                                            std::nullopt,
                                            ShareNonce(it,
                                                       it.worker.nonce_prefix,
                                                       cursor))
                              .accepted);
            BOOST_CHECK_EQUAL(last_share(id).getInt<int64_t>(), GetTime());
        }
        // Neither a refused share nor time passing changes it.
        const int64_t arrived = GetTime();
        SetMockTime(arrived + 5);
        BOOST_CHECK(!pool->SubmitShare(config, m_node, it.job.job_id, id,
                                       it.job.header_134.GetBlockTime() + 61,
                                       0)
                         .accepted);
        BOOST_CHECK_EQUAL(last_share(id).getInt<int64_t>(), arrived);
    }
    BOOST_CHECK_EQUAL(Stat(pool->GetPoolInfoJSON(), "active_workers"), 2U);
    BOOST_CHECK_GT(pool->GetPoolInfoJSON().find_value("pool_hashrate").get_real(),
                   0.0);
    const std::string unpaid =
        pool->GetWorkerStatsJSON(address).find_value("unpaid_weight").get_str();

    SetMockTime(GetTime() + 121);
    BOOST_CHECK_EQUAL(Stat(pool->GetPoolInfoJSON(), "active_workers"), 0U);
    BOOST_CHECK_EQUAL(pool->GetPoolInfoJSON().find_value("pool_hashrate").get_real(),
                      0.0);
    pool->ReleaseHeldBlock(m_node);
    const UniValue stats = pool->GetWorkerStatsJSON(address);
    BOOST_CHECK_EQUAL(Stat(stats, "accepted_shares"), 0U);
    BOOST_CHECK(stats.find_value("last_share_time").isNull());
    BOOST_CHECK_EQUAL(stats.find_value("unpaid_weight").get_str(), unpaid);
}

// 200 workers, each at about a share every 5 seconds for 10 minutes: a fast
// start with shares in flight as its target tightens, then a job handed out
// every 5 seconds and one with each share, the share on the job before the
// last. Beside them a caller asks for 50,000 jobs under ids of its own
// making, and fills some of them with shares at the easiest target a minute
// ahead of their jobs. No share of the 200 is rejected, none of them is
// forgotten, a block one of them finds is a block, and once they stop the
// pool counts none.
BOOST_AUTO_TEST_CASE(two_hundred_workers_for_ten_minutes) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    constexpr int WORKERS = 200;
    struct Sim {
        std::string id;
        uint32_t prefix{0};
        uint64_t cursor{0};
        std::deque<IssuedJob> jobs;
        uint256 target;
    };
    std::vector<Sim> sims(WORKERS);
    std::map<std::string, uint64_t> rejects;
    uint64_t accepted = 0;
    const auto fetch = [&](Sim &sim) {
        IssuedJob it = Issue(*pool, config, m_node, sim.id);
        sim.prefix = it.worker.nonce_prefix;
        sim.jobs.push_back(std::move(it));
        while (sim.jobs.size() > 2) sim.jobs.pop_front();
    };
    const auto submit = [&](Sim &sim, const IssuedJob &it, bool past_target) {
        const uint64_t nonce =
            past_target
                ? NonceBetween(it.job, sim.prefix, it.share_target, sim.target,
                               sim.cursor)
                : ShareNonce(it, sim.prefix, sim.cursor);
        const auto res = pool->SubmitShare(config, m_node, it.job.job_id, sim.id,
                                           std::nullopt, nonce);
        if (res.accepted) {
            ++accepted;
            sim.target = res.share_target;
        } else {
            ++rejects[res.reason];
        }
    };

    // 119 rounds of the caller, 421 job requests each, 4 of them filled.
    constexpr int FREE_PER_ROUND = 421;
    constexpr int FILLED_PER_ROUND = 4;
    int free_ids = 0;
    uint64_t free_refused = 0;
    uint64_t free_taken = 0;
    const auto hostile = [&] {
        for (int i = 0; i < FREE_PER_ROUND; ++i) {
            const std::string id = strprintf("free_%d", free_ids++);
            IssuedJob it;
            try {
                it = Issue(*pool, config, m_node, id);
            } catch (const lotus::v2::node::MiningJobRetry &) {
                ++free_refused;
                continue;
            }
            if (i >= FILLED_PER_ROUND) {
                continue;
            }
            const uint64_t rolled = it.job.header_134.GetBlockTime() + 60;
            uint64_t cursor = 0;
            for (size_t n = 0; n <= lotus::v2::node::POOL_JOB_SHARES; ++n) {
                if (pool->SubmitShare(config, m_node, it.job.job_id, id,
                                      rolled,
                                      ShareNonce(it, it.worker.nonce_prefix,
                                                 cursor, rolled))
                        .accepted) {
                    ++free_taken;
                }
            }
        }
    };

    const int64_t start = GetTime();
    for (int w = 0; w < WORKERS; ++w) {
        sims[w].id = strprintf("sim_%d", w);
    }
    // The start: three shares at once on the first job, the third past
    // the target the second's reply tightened.
    for (Sim &sim : sims) {
        fetch(sim);
        const IssuedJob first = sim.jobs.back();
        submit(sim, first, false);
        submit(sim, first, false);
        submit(sim, first, true);
        fetch(sim);
    }
    hostile();
    SetMockTime(start + 12);
    for (int64_t t = 12; t <= 600; t += 5) {
        SetMockTime(start + t);
        for (int w = 0; w < WORKERS; ++w) {
            Sim &sim = sims[w];
            // The 5-second refresh, then the share found on the job before
            // it, then the job asked for with the share.
            fetch(sim);
            submit(sim, sim.jobs.front(), false);
            fetch(sim);
            if (w == WORKERS / 2) {
                hostile();
            }
        }
    }
    BOOST_CHECK(rejects.empty());
    for (const auto &[reason, count] : rejects) {
        BOOST_TEST_MESSAGE(strprintf("%s: %u", reason, count));
    }
    BOOST_CHECK_EQUAL(accepted, uint64_t{WORKERS} * (3 + 118));
    BOOST_CHECK_GE(free_ids, 50'000);
    BOOST_CHECK_EQUAL(free_refused, 0U);
    BOOST_CHECK_EQUAL(free_taken, uint64_t{119} * FILLED_PER_ROUND *
                                      lotus::v2::node::POOL_JOB_SHARES);
    for (const Sim &sim : sims) {
        BOOST_CHECK_EQUAL(Stat(pool->GetWorkerStatsJSON(sim.id),
                               "accepted_shares"),
                          3U + 118U);
    }
    const IssuedJob &last = sims[0].jobs.back();
    const auto block = pool->SubmitShare(
        config, m_node, last.job.job_id, sims[0].id, std::nullopt,
        FindShareNonce(last.job.header_134, sims[0].prefix,
                       last.job.network_target, last.job.network_target,
                       /*require_above_network_target=*/false,
                       sims[0].cursor + 1));
    BOOST_CHECK_EQUAL(block.reason, "accepted");
    BOOST_CHECK(block.block_found);

    SetMockTime(start + 600 + 121);
    BOOST_CHECK_EQUAL(Stat(pool->GetPoolInfoJSON(), "active_workers"), 0U);
    BOOST_CHECK_EQUAL(pool->GetPoolInfoJSON().find_value("pool_hashrate").get_real(),
                      0.0);
}

// Kept jobs and the hashes of accepted shares shared one memory budget, kept
// by forgetting the oldest jobs. Shares with their time rolled a minute ahead
// of their job, which forgetting no job could make useless, filled it (some
// 932,000 of them on one job), and from then on every job was forgotten
// before each share was looked at.
BOOST_AUTO_TEST_CASE(share_hashes_never_displace_jobs) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    const IssuedJob honest = Issue(*pool, config, m_node, "honest");
    const IssuedJob hostile = Issue(*pool, config, m_node, "hostile");
    const uint64_t rolled = hostile.job.header_134.GetBlockTime() + 60;
    // More than 64 MiB of hashes, at the pool's reckoning of 72 bytes each.
    constexpr uint64_t FLOOD = (uint64_t{64} << 20) / 72 + 1000;
    uint64_t cursor = 0;
    uint64_t taken = 0;
    while (taken < FLOOD &&
           pool->SubmitShare(config, m_node, hostile.job.job_id, "hostile",
                             rolled,
                             ShareNonce(hostile, hostile.worker.nonce_prefix,
                                        cursor, rolled))
               .accepted) {
        ++taken;
    }
    BOOST_TEST_MESSAGE(strprintf("hostile shares taken: %u", taken));
    // A job takes so many shares, and no more: it is counted with room for
    // them when it is made, so its shares never take any other job's place.
    BOOST_CHECK_EQUAL(taken, lotus::v2::node::POOL_JOB_SHARES);
    uint64_t honest_cursor = 0;
    BOOST_CHECK_EQUAL(
        pool->SubmitShare(config, m_node, honest.job.job_id, "honest",
                          std::nullopt,
                          ShareNonce(honest, honest.worker.nonce_prefix,
                                     honest_cursor))
            .reason,
        "accepted");
}

// A job request proves no work, yet the worker it made took the place of
// the worker heard from least recently, with its jobs: requests under made
// up ids pushed out every worker that had found shares, and the blocks they
// found next were rejected.
BOOST_AUTO_TEST_CASE(job_requests_without_work_never_displace_workers_with_shares) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    // Workers of their own addresses, so that coinbases are large.
    std::vector<IssuedJob> honest;
    std::vector<std::string> ids;
    for (int i = 0; i < 300; ++i) {
        CKey key;
        key.MakeNewKey(true);
        ids.push_back(NativeAddress(key) + ".rig");
        honest.push_back(Issue(*pool, config, m_node, ids.back()));
        uint64_t cursor = 0;
        BOOST_REQUIRE(pool->SubmitShare(config, m_node,
                                        honest.back().job.job_id, ids.back(),
                                        std::nullopt,
                                        ShareNonce(honest.back(),
                                                   honest.back().worker.nonce_prefix,
                                                   cursor))
                          .accepted);
        // A job that pays the unpaid work there is now.
        honest.back() = Issue(*pool, config, m_node, ids.back());
    }
    uint64_t refused = 0;
    for (size_t i = 0; i < lotus::v2::node::POOL_MAX_WORKERS + 1000; ++i) {
        try {
            Issue(*pool, config, m_node, strprintf("free_%u", i));
        } catch (const lotus::v2::node::MiningJobRetry &) {
            ++refused;
        }
    }
    BOOST_TEST_MESSAGE(strprintf("free requests refused: %u", refused));
    std::map<std::string, uint64_t> reasons;
    for (size_t i = 0; i < honest.size(); ++i) {
        uint64_t cursor = 1000;
        ++reasons[pool->SubmitShare(config, m_node, honest[i].job.job_id,
                                    ids[i], std::nullopt,
                                    ShareNonce(honest[i],
                                               honest[i].worker.nonce_prefix,
                                               cursor))
                      .reason];
    }
    for (const auto &[reason, count] : reasons) {
        BOOST_TEST_MESSAGE(strprintf("%s: %u", reason, count));
    }
    BOOST_CHECK_EQUAL(reasons["accepted"], honest.size());
    // And a block found on a kept job is a block.
    const IssuedJob &last = honest.back();
    const auto block = pool->SubmitShare(
        config, m_node, last.job.job_id, ids.back(), std::nullopt,
        FindShareNonce(last.job.header_134, last.worker.nonce_prefix,
                       last.job.network_target, last.job.network_target,
                       /*require_above_network_target=*/false, 5000));
    BOOST_CHECK_EQUAL(block.reason, "accepted");
    BOOST_CHECK(block.block_found);
}

// Past the worker cap, a new worker took the place of whichever worker
// without a share had asked for a job least recently: one address asking
// under made up names pushed out the workers of every other address that
// were still on their first job, and the shares they found were rejected.
BOOST_AUTO_TEST_CASE(names_made_up_under_one_address_displace_only_its_own) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    const auto address = [] {
        CKey key;
        key.MakeNewKey(true);
        return NativeAddress(key);
    };
    // Workers of their own addresses on their first job.
    std::vector<IssuedJob> honest;
    std::vector<std::string> ids;
    for (int i = 0; i < 50; ++i) {
        ids.push_back(address() + ".rig");
        honest.push_back(Issue(*pool, config, m_node, ids.back()));
    }
    const std::string flooder = address();
    for (size_t i = 0; i < lotus::v2::node::POOL_MAX_WORKERS + 1000; ++i) {
        Issue(*pool, config, m_node, strprintf("%s.%u", flooder, i));
    }
    // A worker that joins the full pool takes a place of the flooder's.
    ids.push_back(address() + ".rig");
    honest.push_back(Issue(*pool, config, m_node, ids.back()));
    Issue(*pool, config, m_node, flooder + ".last");
    BOOST_CHECK_EQUAL(
        pool->GetPoolInfoJSON().find_value("active_workers").getInt<uint64_t>(),
        lotus::v2::node::POOL_MAX_WORKERS);

    std::map<std::string, uint64_t> reasons;
    for (size_t i = 0; i < honest.size(); ++i) {
        uint64_t cursor = 0;
        ++reasons[pool->SubmitShare(config, m_node, honest[i].job.job_id,
                                    ids[i], std::nullopt,
                                    ShareNonce(honest[i],
                                               honest[i].worker.nonce_prefix,
                                               cursor))
                      .reason];
    }
    for (const auto &[reason, count] : reasons) {
        BOOST_TEST_MESSAGE(strprintf("%s: %u", reason, count));
    }
    BOOST_CHECK_EQUAL(reasons["accepted"], honest.size());
}

// Jobs fill the pool's memory: those of one name with a share, and those
// asked for without one, by one name or by one name each of thousands of
// addresses. Whoever has the most gives up its oldest, and jobs without a
// share take no more than an eighth.
BOOST_AUTO_TEST_CASE(whoever_fills_the_memory_displaces_its_own_jobs) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    uint64_t cursor = 0;
    const auto submit = [&](const IssuedJob &it) {
        return pool
            ->SubmitShare(config, m_node, it.job.job_id, it.worker.worker_id,
                          std::nullopt,
                          ShareNonce(it, it.worker.nonce_prefix, cursor))
            .accepted;
    };
    const auto new_name = [] {
        CKey key;
        key.MakeNewKey(true);
        return NativeAddress(key) + ".miner";
    };
    // Its rigs ask in turn, each for its next job.
    const auto ask = [&](const std::string &name, int requests) {
        std::vector<IssuedJob> jobs;
        for (int i = 0; i < requests; ++i) {
            jobs.push_back(Issue(*pool, config, m_node, name));
            jobs.back().job.template_txs.reset();
        }
        return jobs;
    };
    // How many of the jobs are kept, which are the newest ones.
    const auto kept = [&](const std::vector<IssuedJob> &jobs) {
        const auto oldest = std::find_if(jobs.rbegin(), jobs.rend(),
                                         [&](auto &it) { return !submit(it); });
        BOOST_CHECK(std::none_of(oldest, jobs.rend(), submit));
        return size_t(oldest - jobs.rbegin());
    };
    for (const bool one_name : {true, false}) {
        pool->Reset();
        // Enough addresses with unpaid work to fill a coinbase, each then on
        // its next job.
        std::vector<IssuedJob> others;
        for (int i = 0; i < 230; ++i) {
            others.push_back(Issue(*pool, config, m_node, new_name()));
            BOOST_REQUIRE(submit(others.back()));
        }
        for (IssuedJob &it : others) {
            it = Issue(*pool, config, m_node, it.worker.worker_id);
        }
        const std::string farm = new_name();
        BOOST_REQUIRE(submit(Issue(*pool, config, m_node, farm)));
        std::vector<IssuedJob> farm_jobs = ask(farm, 4000);
        BOOST_CHECK_EQUAL(farm_jobs.back().job.coinbase_tx->vout.size(),
                          farm_jobs.front().job.coinbase_tx->vout.size());

        // One name with a share has all the memory there is: miners that
        // join get their jobs, and their first shares count.
        const auto single = ask(new_name(), 1), rigs = ask(new_name(), 16);
        ask(farm, 100);
        BOOST_CHECK_EQUAL(kept(single), 1);
        BOOST_CHECK_EQUAL(kept(rigs), 16);

        // Then more jobs are asked for without a share than all that fit.
        farm_jobs = ask(farm, 4000);
        const std::string flooder = new_name();
        const auto flood = [&](int requests) {
            for (int i = 0; i < requests; ++i) {
                ask(one_name ? flooder : new_name(), 1);
            }
        };
        flood(4000);
        const auto late_rigs = ask(new_name(), 16);
        flood(300);
        BOOST_CHECK(std::all_of(others.begin(), others.end(), submit));
        const size_t farm_kept = kept(farm_jobs), late_kept = kept(late_rigs);
        BOOST_TEST_MESSAGE(strprintf(
            "coinbase of %u bytes, %u bytes a job; flood from %s: the farm "
            "keeps %u jobs, 16 new rigs keep %u",
            ::GetSerializeSize(*farm_jobs.back().job.coinbase_tx),
            farm_jobs.back().job.bytes, one_name ? "one name" : "addresses",
            farm_kept, late_kept));
        // 2,000 rigs keep the job they are on.
        BOOST_CHECK_GT(farm_kept, 2000U);
        // Rigs of a new name keep theirs in a flood from one name. Among
        // thousands of addresses with a job each, they have the most and
        // keep one, until one of them finds a share or as many others have
        // asked as jobs fit in the eighth: 379 with these coinbases.
        BOOST_CHECK_EQUAL(late_kept, one_name ? 16 : 1);
    }
}

// By address, a hundred rigs of one farm, each under a name of its own, have
// the most jobs as soon as many addresses with a share each ask for more than
// fit, and lose those they are on. Each name has done work and counts alone.
BOOST_AUTO_TEST_CASE(named_rigs_of_one_address_keep_their_jobs) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    const auto new_address = [] {
        CKey key;
        key.MakeNewKey(true);
        return NativeAddress(key);
    };
    for (const int hostile : {100, 300}) {
        pool->Reset();
        uint64_t cursor = 0;
        const auto submit = [&](const IssuedJob &it) {
            return pool
                ->SubmitShare(config, m_node, it.job.job_id,
                              it.worker.worker_id, std::nullopt,
                              ShareNonce(it, it.worker.nonce_prefix, cursor))
                .accepted;
        };
        std::vector<std::string> rigs, others;
        const std::string farm = new_address();
        for (int i = 0; i < 100; ++i) {
            rigs.push_back(strprintf("%s.rig%d", farm, i));
        }
        for (int i = 0; i < hostile; ++i) {
            others.push_back(new_address());
        }
        rigs.push_back(new_address());
        // Enough addresses with unpaid work to fill a coinbase.
        std::vector<std::string> paid;
        for (int i = 0; i < 230; ++i) {
            paid.push_back(new_address());
        }
        for (const auto &names : {paid, rigs, others}) {
            for (const std::string &name : names) {
                BOOST_REQUIRE(submit(Issue(*pool, config, m_node, name)));
            }
        }
        std::vector<IssuedJob> jobs;
        // The last name is a farm that has 100 rigs under it.
        rigs.insert(rigs.end(), 99, rigs.back());
        for (const std::string &name : rigs) {
            jobs.push_back(Issue(*pool, config, m_node, name));
            jobs.back().job.template_txs.reset();
        }
        for (int i = 0; i < 5000; ++i) {
            Issue(*pool, config, m_node, others[i % others.size()]);
        }
        const auto one_name = jobs.begin() + 100;
        BOOST_CHECK_EQUAL(std::count_if(jobs.begin(), one_name, submit), 100);
        const auto kept = std::count_if(one_name, jobs.end(), submit);
        BOOST_TEST_MESSAGE(strprintf(
            "%d hostile names: 100 rigs under one name keep %d jobs", hostile,
            kept));
        BOOST_CHECK_GE(kept, 8);
    }
}

// A share's hash was remembered in memory only, and the pool's coinbase had
// nothing of its own: after a restart on the same tip, a job could have the
// header of one handed out before it, and a share sent before the restart
// was credited again.
BOOST_AUTO_TEST_CASE(a_share_is_credited_once_across_a_restart) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    const IssuedJob before = Issue(*pool, config, m_node, "rig");
    const uint64_t time = before.job.header_134.GetBlockTime() + 60;
    uint64_t cursor = 0;
    const uint64_t nonce =
        ShareNonce(before, before.worker.nonce_prefix, cursor, time);
    const auto sent = pool->SubmitShare(config, m_node, before.job.job_id,
                                        "rig", time, nonce);
    BOOST_REQUIRE(sent.accepted);

    node::StopMiningPool(m_node);
    auto restarted = std::make_shared<node::MiningPoolManager>();
    restarted->Configure(*m_node.args, config,
                         node::PoolUnpaidPath(*m_node.args));
    std::atomic_store(&m_node.mining_pool, restarted);
    SetMockTime(GetTime() + 30);
    const IssuedJob after = Issue(*restarted, config, m_node, "rig");
    BOOST_REQUIRE_EQUAL(after.worker.nonce_prefix, before.worker.nonce_prefix);
    // The same nonce and time on the new job are another hash: work the
    // pool does itself, worth one hash, as any nonce sent unsought is.
    BOOST_CHECK(restarted
                    ->SubmitShare(config, m_node, after.job.job_id, "rig",
                                  time, nonce)
                    .share_hash != sent.share_hash);
}

// A job's time never went back, so that share hashes could be forgotten by
// time. Once the clock went back, jobs kept a time ahead of it, and the
// blocks found on them were too far in the future for nodes to take.
BOOST_AUTO_TEST_CASE(a_job_time_follows_the_clock_back) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    pool->Reset();
    const int64_t now = GetTime();
    SetMockTime(now + 3 * 60 * 60);
    Issue(*pool, config, m_node, "rig");
    SetMockTime(now);
    const IssuedJob it = Issue(*pool, config, m_node, "rig");
    BOOST_CHECK_LE(int64_t(it.job.header_134.GetBlockTime()) +
                       int64_t(lotus::v2::node::POOL_TIME_ROLL_SEC),
                   now + MAX_FUTURE_BLOCK_TIME);
}

// Exercise the real job builder and the cached coinbase used by SubmitShare,
// rather than fabricating a transaction that bypasses pool payout assembly.
BOOST_AUTO_TEST_CASE(coinbase_outputs_survive_wire_round_trip) {
    const Config &config = GetConfig();
    auto pool_ptr = node::GetMiningPool(m_node);
    auto &pool = *pool_ptr;
    pool.Reset();
    const auto payout = AddressRoot(NativeAddress(coinbaseKey));
    pool.Configure(*m_node.args, config);
    lotus::v2::node::PoolJob cached;
    const UniValue job = pool.GetMiningJobJSON(config, m_node, "sub:wire", &cached);
    BOOST_REQUIRE(cached.coinbase_tx);
    const CTransaction &coinbase = *cached.coinbase_tx;
    DataStream stream;
    stream << coinbase;
    const auto serialized = HexStr(stream);
    const CTransaction decoded(deserialize, stream);
    BOOST_CHECK_EQUAL(decoded.GetId(), coinbase.GetId());
    BOOST_CHECK_EQUAL(decoded.GetHash(), coinbase.GetHash());
    BOOST_REQUIRE_EQUAL(decoded.vout.size(), coinbase.vout.size());
    BOOST_REQUIRE(!coinbase.vout.empty());
    BOOST_CHECK(coinbase.vout[0].vBranches == std::vector<lotus::v2::Hash32>{payout});
    BOOST_CHECK(decoded.vout[0].vBranches == std::vector<lotus::v2::Hash32>{payout});
    BOOST_CHECK_EQUAL(job.find_value("coinbase_tx_hex").get_str(), EncodeHexTx(coinbase));
    for (size_t i = 0; i < coinbase.vout.size(); ++i) {
        BOOST_CHECK(decoded.vout[i].scriptPubKey == coinbase.vout[i].scriptPubKey);
        BOOST_CHECK(decoded.vout[i] == coinbase.vout[i]);
        BOOST_CHECK(decoded.vout[i].ToV2Output() == coinbase.vout[i].ToV2Output());
    }
    DataStream reencoded;
    reencoded << decoded;
    BOOST_CHECK_EQUAL(HexStr(reencoded), serialized);
}

namespace {
//! The last data push of a native coinbase's data.
std::vector<uint8_t> LastCoinbasePush(const CTransaction &coinbase) {
    const CScript script = node::GetCoinbaseScript(coinbase);
    CScript::const_iterator pc = script.begin();
    std::vector<uint8_t> last, data;
    opcodetype op;
    while (script.GetOp(pc, op, data)) {
        last = data;
    }
    return last;
}

//! More workers with one share each than a coinbase has room to pay.
std::vector<std::string>
ShareFromEachOf230Workers(node::NodeContext &node,
                          node::MiningPoolManager &pool) {
    std::vector<std::string> addresses;
    for (size_t i = 0; i < 230; ++i) {
        CKey key;
        key.MakeNewKey(true);
        addresses.push_back(NativeAddress(key));
        lotus::v2::node::PoolJob job;
        lotus::v2::node::PoolWorker worker;
        pool.GetMiningJobJSON(GetConfig(), node, addresses.back(), &job,
                              &worker);
        const auto result = pool.SubmitShare(
            GetConfig(), node, job.job_id, addresses.back(), std::nullopt,
            FindShareNonce(job.header_134, worker.nonce_prefix,
                           worker.share_target, job.network_target, true));
        BOOST_REQUIRE(result.accepted && !result.block_found);
    }
    return addresses;
}

//! What a job's coinbase pays its workers, having checked that it pays each
//! worker whose work it takes once, and the worker reward exactly.
std::map<lotus::v2::node::PoolPayee, Amount>
PaidWorkers(const lotus::v2::node::PoolJob &job) {
    std::set<lotus::v2::node::PoolPayee> payees;
    for (const auto &item : job.work) {
        payees.insert(item.payee);
    }
    std::map<lotus::v2::node::PoolPayee, Amount> out;
    Amount total = Amount::zero();
    for (const CTxOut &o : job.coinbase_tx->vout) {
        if (payees.count(o.vBranches.at(0))) {
            BOOST_CHECK(out.emplace(o.vBranches.at(0), o.nValue).second);
            total += o.nValue;
        }
    }
    BOOST_CHECK_EQUAL(out.size(), payees.size());
    BOOST_CHECK(total == job.worker_reward);
    BOOST_CHECK(job.worker_reward + job.operator_commission ==
                job.block_reward);
    BOOST_CHECK_LE(::GetSerializeSize(*job.coinbase_tx),
                   lotus::v2::MAX_COINBASE_BYTES);
    return out;
}
} // namespace

// A worker's message goes in its job's coinbase data, after the payouts,
// within the coinbase bounds consensus already sets, and a block found on
// the job carries it. Without a message a job is what it was.
BOOST_AUTO_TEST_CASE(a_worker_message_goes_in_its_coinbase) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    CKey keyA, keyB;
    keyA.MakeNewKey(true);
    keyB.MakeNewKey(true);
    const std::string addrA = NativeAddress(keyA), addrB = NativeAddress(keyB);

    // Absent: no message fields, and the coinbase data is height, OP_0 and
    // the job's tag, as before.
    lotus::v2::node::PoolJob plain;
    const UniValue plain_json =
        pool->GetMiningJobJSON(config, m_node, addrA, &plain);
    BOOST_CHECK(plain_json.find_value("message_included").isNull());
    BOOST_CHECK(plain_json.find_value("message_max_bytes").isNull());
    const CScript plain_script = node::GetCoinbaseScript(*plain.coinbase_tx);

    // Present: pushed last, and nothing else changes, payouts included.
    const std::string text = "Let there be light.";
    lotus::v2::node::PoolJob with;
    const UniValue with_json =
        pool->GetMiningJobJSON(config, m_node, addrA, &with, nullptr, text);
    BOOST_CHECK(with_json.find_value("message_included").get_bool());
    BOOST_CHECK_EQUAL(
        with_json.find_value("message_max_bytes").getInt<uint64_t>(), 1024U);
    BOOST_CHECK(LastCoinbasePush(*with.coinbase_tx) ==
                std::vector<uint8_t>(text.begin(), text.end()));
    BOOST_CHECK_EQUAL(with_json.find_value("coinbase_outputs").write(),
                      plain_json.find_value("coinbase_outputs").write());
    BOOST_CHECK_EQUAL(
        with_json.find_value("worker_reward_sats").getInt<int64_t>(),
        plain_json.find_value("worker_reward_sats").getInt<int64_t>());
    BOOST_CHECK(with.coinbase_tx->vout == plain.coinbase_tx->vout);
    // The same script but for the tag, which names the job.
    BOOST_CHECK_EQUAL(node::GetCoinbaseScript(*with.coinbase_tx).size(),
                      plain_script.size() + 1 + text.size());

    // Bytes that are not text are written as they are.
    const std::string bytes{"\x00\xff\x01 \xc0\x80", 6};
    lotus::v2::node::PoolJob raw;
    BOOST_CHECK(
        pool->GetMiningJobJSON(config, m_node, addrB, &raw, nullptr, bytes)
            .find_value("message_included")
            .get_bool());
    BOOST_CHECK(LastCoinbasePush(*raw.coinbase_tx) ==
                std::vector<uint8_t>(bytes.begin(), bytes.end()));

    // Longer than the pool takes: the job is handed out without it, and the
    // reply says how long one may be.
    const std::string longest(lotus::v2::node::POOL_MAX_MESSAGE_BYTES, 'x');
    lotus::v2::node::PoolJob too_long, at_limit;
    const UniValue too_long_json = pool->GetMiningJobJSON(
        config, m_node, addrA, &too_long, nullptr, longest + "x");
    BOOST_CHECK(!too_long_json.find_value("message_included").get_bool());
    BOOST_CHECK_EQUAL(
        too_long_json.find_value("message_max_bytes").getInt<uint64_t>(),
        lotus::v2::node::POOL_MAX_MESSAGE_BYTES);
    BOOST_CHECK_EQUAL(node::GetCoinbaseScript(*too_long.coinbase_tx).size(),
                      plain_script.size());
    BOOST_CHECK(too_long.coinbase_tx->vout == plain.coinbase_tx->vout);
    BOOST_CHECK(pool->GetMiningJobJSON(config, m_node, addrA, &at_limit,
                                       nullptr, longest)
                    .find_value("message_included")
                    .get_bool());
    BOOST_CHECK(LastCoinbasePush(*at_limit.coinbase_tx) ==
                std::vector<uint8_t>(longest.begin(), longest.end()));
    TxValidationState state;
    BOOST_CHECK(CheckCoinbase(*at_limit.coinbase_tx, state));

    // Two workers, two messages, each in its own job's coinbase; the block
    // found on B's job carries B's message.
    lotus::v2::node::PoolJob jobA, jobB;
    pool->GetMiningJobJSON(config, m_node, addrA, &jobA, nullptr, "from A");
    const UniValue jsonB =
        pool->GetMiningJobJSON(config, m_node, addrB, &jobB, nullptr, "from B");
    BOOST_CHECK(LastCoinbasePush(*jobA.coinbase_tx) ==
                std::vector<uint8_t>({'f', 'r', 'o', 'm', ' ', 'A'}));
    BOOST_CHECK(LastCoinbasePush(*jobB.coinbase_tx) ==
                std::vector<uint8_t>({'f', 'r', 'o', 'm', ' ', 'B'}));
    BOOST_CHECK(jobA.header_134.hashMerkleRoot !=
                jobB.header_134.hashMerkleRoot);
    // The state root is the template's, whoever finds the block.
    BOOST_CHECK(jobA.header_134.hashStateRoot == jobB.header_134.hashStateRoot);

    CBlockHeader header;
    BOOST_REQUIRE(
        DecodeHexBlockHeader(header, jsonB.find_value("header_hex").get_str()));
    const uint64_t nonce = FindShareNonce(
        header, jsonB.find_value("nonce_prefix").getInt<uint32_t>(),
        Uint256FromNumericHex(jsonB.find_value("share_target").get_str()),
        Uint256FromNumericHex(jsonB.find_value("network_target").get_str()),
        false);
    const auto found = pool->SubmitShare(
        config, m_node, jsonB.find_value("job_id_num").getInt<uint64_t>(),
        addrB, std::nullopt, nonce);
    BOOST_REQUIRE(found.accepted);
    BOOST_REQUIRE(found.block_found);
    CBlock block;
    {
        LOCK(cs_main);
        const CBlockIndex *tip = m_node.chainman->ActiveTip();
        BOOST_REQUIRE_EQUAL(tip->GetBlockHash(), found.block_hash);
        BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlock(block, *tip));
    }
    BOOST_CHECK(LastCoinbasePush(*block.vtx[0]) ==
                std::vector<uint8_t>({'f', 'r', 'o', 'm', ' ', 'B'}));
    BOOST_CHECK(block.vtx[0]->vout == jobB.coinbase_tx->vout);
}

// The room a message has is what both coinbase bounds leave: the data's
// 8,192 bytes and the coinbase's 10,000.
// A message goes in only while both coinbase bounds hold with it: the
// data's 8,192 bytes and the coinbase's 10,000.
BOOST_AUTO_TEST_CASE(a_coinbase_message_keeps_the_consensus_bounds) {
    using Pool = node::MiningPoolManager;
    CMutableTransaction coinbase =
        node::CreateCoinbaseShell(7, BlockHash(), 1000);
    node::SetCoinbaseOutputs(
        coinbase, {V0LeafOutput(Amount::zero(), CScript() << OP_RETURN)});
    // A push of more than 255 bytes takes three bytes of opcode and length.
    const size_t data_room = lotus::v2::MAX_COINBASE_DATA_BYTES -
                             node::GetCoinbaseScript(coinbase).size() - 3;
    CMutableTransaction fits = coinbase, over = coinbase;
    BOOST_CHECK(
        Pool::AppendCoinbaseMessage(fits, std::vector<uint8_t>(data_room, 1)));
    BOOST_CHECK(!Pool::AppendCoinbaseMessage(
        over, std::vector<uint8_t>(data_room + 1, 1)));
    BOOST_CHECK(over == coinbase);
    // Outputs that leave less make the coinbase size the bound.
    std::vector<CTxOut> outputs;
    while (::GetSerializeSize(coinbase) < 9'500) {
        outputs.push_back(V0LeafOutput(Amount::zero(), CScript() << OP_RETURN));
        node::SetCoinbaseOutputs(coinbase, outputs);
    }
    over = coinbase;
    BOOST_CHECK(!Pool::AppendCoinbaseMessage(
        over,
        std::vector<uint8_t>(lotus::v2::node::POOL_MAX_MESSAGE_BYTES, 1)));
    BOOST_CHECK(over == coinbase);
    fits = coinbase;
    BOOST_CHECK(
        Pool::AppendCoinbaseMessage(fits, std::vector<uint8_t>(400, 1)));
    BOOST_CHECK_LE(::GetSerializeSize(fits), lotus::v2::MAX_COINBASE_BYTES);
    // The layout the explorer reads (explorer/tests/coinbase-data.test.mjs
    // has these vectors): height, OP_0, the job's 16-byte tag, the message.
    const std::string text = "Let there be light.";
    for (const auto &[height, hex] :
         std::vector<std::pair<int, std::string>>{
             {1000, "02e8030010" + std::string(32, '1') +
                        "134c6574207468657265206265206c696768742e"},
             // Heights whose own bytes are text, "!" and "BA".
             {33, "01210010" + std::string(32, '1') +
                      "134c6574207468657265206265206c696768742e"},
             {16706, "0242410010" + std::string(32, '1') +
                         "134c6574207468657265206265206c696768742e"},
             {3, "530010" + std::string(32, '1') +
                     "134c6574207468657265206265206c696768742e"}}) {
        CMutableTransaction shell =
            node::CreateCoinbaseShell(7, BlockHash(), height);
        node::SetCoinbaseScript(shell, node::GetCoinbaseScript(shell)
                                           << std::vector<uint8_t>(16, 0x11));
        node::SetCoinbaseOutputs(
            shell, {V0LeafOutput(Amount::zero(), CScript() << OP_RETURN)});
        BOOST_REQUIRE(Pool::AppendCoinbaseMessage(shell, MakeUCharSpan(text)));
        BOOST_CHECK_EQUAL(HexStr(shell.vin[0].vCoinbaseData), hex);
    }
}

// A coinbase full of payouts makes room for a message of the longest the
// pool takes by paying fewer workers, as the payout rule picks them with
// fewer outputs. The worker reward is the same, and those left out keep
// their unpaid work and are paid by the next block.
BOOST_AUTO_TEST_CASE(a_message_in_a_full_coinbase_defers_the_fewest_payouts) {
    using lotus::v2::node::PoolJob;
    using lotus::v2::node::PoolPayee;
    using lotus::v2::node::PoolWorker;
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    const std::vector<std::string> addresses =
        ShareFromEachOf230Workers(m_node, *pool);

    LetRealTimeTargetPass();
    const std::string longest(lotus::v2::node::POOL_MAX_MESSAGE_BYTES, 'm');
    PoolJob full, with;
    PoolWorker worker;
    const UniValue full_json =
        pool->GetMiningJobJSON(config, m_node, addresses[0], &full);
    const UniValue with_json = pool->GetMiningJobJSON(
        config, m_node, addresses[0], &with, &worker, longest);
    BOOST_REQUIRE(with_json.find_value("message_included").get_bool());
    BOOST_CHECK(LastCoinbasePush(*with.coinbase_tx) ==
                std::vector<uint8_t>(longest.begin(), longest.end()));
    const auto paid_full = PaidWorkers(full), paid_with = PaidWorkers(with);
    // Without a message the coinbase is the height, OP_0, the job's tag and
    // the payouts, and nothing else.
    BOOST_CHECK(full_json.find_value("message_included").isNull());
    CMutableTransaction bare = node::CreateCoinbaseShell(
        7, full.parent_id, int(full.header_134.nHeight));
    node::SetCoinbaseScript(bare, node::GetCoinbaseScript(bare)
                                      << LastCoinbasePush(*full.coinbase_tx));
    const auto &full_outputs = full.coinbase_tx->vout;
    node::SetCoinbaseOutputs(bare, {full_outputs.begin(), full_outputs.end()});
    BOOST_CHECK(CTransaction(bare) == *full.coinbase_tx);
    // One worker more would not have fitted beside the message.
    BOOST_CHECK_GT(::GetSerializeSize(*with.coinbase_tx) + 2 + 45,
                   lotus::v2::MAX_COINBASE_BYTES);
    // The message did not fit beside the full payouts.
    BOOST_REQUIRE_GT(::GetSerializeSize(*full.coinbase_tx) + longest.size(),
                     lotus::v2::MAX_COINBASE_BYTES);
    // Fewer paid, by no more than the message takes, the same reward.
    BOOST_CHECK_LT(paid_with.size(), paid_full.size());
    const size_t deferred_count = paid_full.size() - paid_with.size();
    BOOST_TEST_MESSAGE("payouts deferred: " << deferred_count);
    BOOST_CHECK_LE(deferred_count, 23U);
    BOOST_CHECK(with.worker_reward == full.worker_reward);
    BOOST_CHECK(with.block_reward == full.block_reward);
    std::set<PoolPayee> deferred;
    for (const auto &[payee, amount] : paid_full) {
        if (!paid_with.count(payee)) {
            deferred.insert(payee);
        }
    }
    for (const auto &[payee, amount] : paid_with) {
        BOOST_CHECK(paid_full.count(payee));
    }
    BOOST_CHECK_EQUAL(deferred.size(), deferred_count);

    // Either job may find the block. The statistics say a worker is paid next
    // only if both pay it, and the smaller payment, whichever job was last.
    const auto check_stats = [&](const auto &expected) {
        for (const std::string &address : addresses) {
            const UniValue stats = pool->GetWorkerStatsJSON(address);
            const Amount amount = expected(AddressRoot(address));
            BOOST_CHECK_EQUAL(stats.find_value("paid_next_block").get_bool(),
                              amount > Amount::zero());
            BOOST_CHECK_EQUAL(
                stats.find_value("expected_payment_sats").getInt<int64_t>(),
                amount / SATOSHI);
        }
    };
    const auto amount_in = [](const std::map<PoolPayee, Amount> &payments,
                              const PoolPayee &payee) {
        const auto it = payments.find(payee);
        return it == payments.end() ? Amount::zero() : it->second;
    };
    const auto smaller = [&](const PoolPayee &payee) {
        return std::min(amount_in(paid_full, payee),
                        amount_in(paid_with, payee));
    };
    check_stats(smaller);
    pool->GetMiningJobJSON(config, m_node, addresses[2]);
    check_stats(smaller);

    // The block found on the message's job takes exactly the work its
    // coinbase pays for: with that put back, the unpaid work is what it was
    // and the share that found the block. Those deferred keep all of theirs.
    using lotus::v2::node::PoolUnpaid;
    const auto find_block = [&](const PoolJob &job, const PoolWorker &finder,
                                const std::string &address) {
        const PoolUnpaid before = pool->GetUnpaid().unpaid;
        const auto found = pool->SubmitShare(
            config, m_node, job.job_id, address, std::nullopt,
            FindShareNonce(job.header_134, finder.nonce_prefix,
                           job.share_target, job.network_target, false));
        BOOST_REQUIRE(found.accepted && found.block_found);
        const PoolUnpaid after = pool->GetUnpaid().unpaid;
        PoolUnpaid restored = after;
        lotus::v2::node::RestorePoolWork(restored, job.work);
        const PoolPayee finder_payee = AddressRoot(address);
        BOOST_CHECK_GT(restored.weight, before.weight);
        restored.work.erase(finder_payee);
        PoolUnpaid others = before;
        others.work.erase(finder_payee);
        BOOST_CHECK(restored.work == others.work);
        CBlock block;
        {
            LOCK(cs_main);
            const CBlockIndex *tip = m_node.chainman->ActiveTip();
            BOOST_REQUIRE_EQUAL(tip->GetBlockHash(), found.block_hash);
            BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlock(block, *tip));
        }
        BOOST_CHECK(*block.vtx[0] == *job.coinbase_tx);
        return std::make_pair(before, after);
    };
    const auto [before, after] = find_block(with, worker, addresses[0]);
    for (const PoolPayee &payee : deferred) {
        if (payee != AddressRoot(addresses[0])) {
            BOOST_CHECK(after.work.at(payee) == before.work.at(payee));
        }
    }

    // The next block, without a message, pays them.
    LetRealTimeTargetPass();
    PoolJob next;
    PoolWorker next_worker;
    pool->GetMiningJobJSON(config, m_node, addresses[1], &next, &next_worker);
    const auto paid_next = PaidWorkers(next);
    for (const PoolPayee &payee : deferred) {
        BOOST_CHECK(paid_next.count(payee));
    }
    // No job on the new tip carries a message.
    check_stats([&](const PoolPayee &p) { return amount_in(paid_next, p); });
    find_block(next, next_worker, addresses[1]);
}

// Payouts deferred for a message stay owed, once, whatever becomes of the job
// or its block: a restart, a block that leaves the chain and comes back, a
// block of somebody else's.
BOOST_AUTO_TEST_CASE(deferred_payouts_survive_restarts_and_reorgs) {
    using lotus::v2::node::PoolJob;
    using lotus::v2::node::PoolPayee;
    using lotus::v2::node::PoolUnpaid;
    using lotus::v2::node::PoolWorker;
    const Config &config = GetConfig();
    ChainstateManager &chainman = *m_node.chainman;
    const std::vector<std::string> addresses =
        ShareFromEachOf230Workers(m_node, *node::GetMiningPool(m_node));
    const std::string longest(lotus::v2::node::POOL_MAX_MESSAGE_BYTES, 'm');
    const auto unpaid = [&] {
        auto pool = node::GetMiningPool(m_node);
        pool->SyncUnpaid(chainman);
        return pool->GetUnpaid().unpaid;
    };
    const auto restart = [&] {
        node::StopMiningPool(m_node);
        auto pool = std::make_shared<node::MiningPoolManager>();
        pool->Configure(*m_node.args, config,
                        node::PoolUnpaidPath(*m_node.args));
        std::atomic_store(&m_node.mining_pool, std::move(pool));
    };
    PoolWorker worker;
    const auto new_job = [&](const std::string &message) {
        LetRealTimeTargetPass();
        PoolJob job;
        node::GetMiningPool(m_node)->GetMiningJobJSON(
            config, m_node, addresses[0], &job, &worker, message);
        return job;
    };
    const auto solve = [&](const PoolJob &job) {
        return node::GetMiningPool(m_node)->SubmitShare(
            config, m_node, job.job_id, addresses[0], std::nullopt,
            FindShareNonce(job.header_134, worker.nonce_prefix,
                           job.share_target, job.network_target, false));
    };
    const auto put_back = [](PoolUnpaid state, const PoolJob &job) {
        lotus::v2::node::RestorePoolWork(state, job.work);
        return state;
    };

    const auto paid_full = PaidWorkers(new_job(""));
    const PoolJob outstanding = new_job(longest);
    const auto paid_with = PaidWorkers(outstanding);
    BOOST_REQUIRE_LT(paid_with.size(), paid_full.size());
    std::set<PoolPayee> deferred;
    for (const auto &[payee, amount] : paid_full) {
        if (!paid_with.count(payee)) {
            deferred.insert(payee);
        }
    }

    // A restart with the job out: nothing is taken for it, its solution is
    // not known any more, and the same request gets the same payouts.
    const PoolUnpaid before = unpaid();
    restart();
    BOOST_CHECK(!solve(outstanding).accepted);
    BOOST_CHECK(unpaid() == before);
    const PoolJob job = new_job(longest);
    BOOST_CHECK(PaidWorkers(job) == paid_with);
    BOOST_CHECK(job.work == outstanding.work);

    // Its block is found: it takes the work it pays for, the deferred keep
    // theirs. Then the block leaves the chain, the node restarts, and the
    // block comes back.
    const auto found = solve(job);
    BOOST_REQUIRE(found.accepted && found.block_found);
    const PoolUnpaid after = unpaid();
    for (const PoolPayee &payee : deferred) {
        if (payee != AddressRoot(addresses[0])) {
            BOOST_CHECK(after.work.at(payee) == before.work.at(payee));
        }
    }
    CBlockIndex *const pool_block =
        WITH_LOCK(cs_main, return chainman.ActiveTip());
    BOOST_REQUIRE_EQUAL(pool_block->GetBlockHash(), found.block_hash);
    // A job with a message on the pool's block, which is about to be orphaned.
    const PoolJob on_orphan = new_job(longest);
    BlockValidationState state;
    BOOST_REQUIRE(
        chainman.ActiveChainstate().InvalidateBlock(state, pool_block));
    const PoolUnpaid orphaned = put_back(after, job);
    BOOST_CHECK(unpaid() == orphaned);
    BOOST_CHECK(!solve(on_orphan).accepted);
    BOOST_CHECK(unpaid() == orphaned);
    restart();
    BOOST_CHECK(unpaid() == orphaned);
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().ResetBlockFailureFlags(pool_block);
    }
    BOOST_REQUIRE(chainman.ActiveChainstate().ActivateBestChain(state));
    BOOST_REQUIRE(WITH_LOCK(cs_main, return chainman.ActiveTip()) ==
                  pool_block);
    BOOST_CHECK(unpaid() == after);

    // The block is orphaned for good by somebody else's, with a job with a
    // message out on the tip that block replaces.
    BOOST_REQUIRE(
        chainman.ActiveChainstate().InvalidateBlock(state, pool_block));
    const PoolJob beaten = new_job(longest);
    CreateAndProcessBlock({}, CScript() << OP_TRUE);
    BOOST_CHECK(unpaid() == orphaned);
    BOOST_CHECK(!solve(beaten).accepted);
    BOOST_CHECK(unpaid() == orphaned);

    // From there every block pays only for work that is unpaid, message or
    // not, until all those deferred have been paid.
    for (int i = 0; !deferred.empty(); ++i) {
        BOOST_REQUIRE_LT(i, 10);
        const PoolUnpaid owed = unpaid();
        const PoolJob next = new_job(i % 2 == 0 ? longest : "");
        for (const auto &[payee, amount] : PaidWorkers(next)) {
            deferred.erase(payee);
        }
        PoolUnpaid scratch = owed;
        BOOST_CHECK(lotus::v2::node::TakePoolWork(scratch, next.work) ==
                    next.work);
        const auto block = solve(next);
        BOOST_REQUIRE(block.accepted && block.block_found);
        // What is unpaid now and what was paid is what was unpaid, and the
        // share that found the block.
        PoolUnpaid sum = put_back(unpaid(), next);
        BOOST_CHECK_GT(sum.weight, owed.weight);
        sum.work.erase(AddressRoot(addresses[0]));
        PoolUnpaid others = owed;
        others.work.erase(AddressRoot(addresses[0]));
        BOOST_CHECK(sum.work == others.work);
    }
}

BOOST_AUTO_TEST_CASE(newsletter_subscriber_worker_credits_and_routing) {
    const Config &config = GetConfig();
    auto pool_ptr = node::GetMiningPool(m_node);
    auto &pool = *pool_ptr;
    pool.Reset();

    // Configure -pooladdress to a known pool operator destination
    CKey poolKey;
    poolKey.MakeNewKey(true);
    const std::string poolAddr = NativeAddress(poolKey);
    m_node.args->ForceSetArg("-pooladdress", poolAddr);
    pool.Configure(*m_node.args, config);

    const UniValue job = pool.GetMiningJobJSON(config, m_node, "sub:alice");
    const uint64_t job_id = job.find_value("job_id_num").getInt<uint64_t>();
    const uint32_t prefix =
        job.find_value("nonce_prefix").getInt<uint32_t>();
    const uint256 share_target =
        Uint256FromNumericHex(job.find_value("share_target").get_str());
    const uint256 net_target =
        Uint256FromNumericHex(job.find_value("network_target").get_str());

    // Verify that sub:alice's coinbase payout is routed to -pooladdress
    const UniValue &cb_outs = job.find_value("coinbase_outputs");
    BOOST_REQUIRE(cb_outs.isArray() && cb_outs.size() >= 1);
    BOOST_CHECK(OutputPaysAddress(cb_outs[0], poolAddr));

    CBlockHeader hdr;
    BOOST_REQUIRE(
        DecodeHexBlockHeader(hdr, job.find_value("header_hex").get_str()));

    uint64_t cursor = 1;
    for (int i = 0; i < 2; ++i) {
        SetMockTime(GetTime() + 5);
        const uint64_t nonce =
            FindShareNonce(hdr, prefix, share_target, net_target,
                           /*require_above_network_target=*/true, cursor);
        cursor = (nonce & 0xFFFFFFFFFFULL) + 1;
        const auto res = pool.SubmitShare(config, m_node, job_id, "sub:alice",
                                          std::nullopt, nonce);
        BOOST_CHECK(res.accepted);
    }

    // Query getpoolworker("sub:alice") via RPC
    JSONRPCRequest wreq;
    wreq.context = &m_node;
    wreq.strMethod = "getpoolworker";
    wreq.params = UniValue(UniValue::VARR);
    wreq.params.push_back("sub:alice");
    const UniValue wstats = tableRPC.execute(config, wreq);

    BOOST_CHECK_EQUAL(wstats.find_value("worker_id").get_str(), "sub:alice");
    BOOST_CHECK_EQUAL(
        wstats.find_value("is_newsletter_subscriber").get_bool(), true);
    BOOST_CHECK_EQUAL(
        wstats.find_value("accepted_shares").getInt<uint64_t>(), 2U);
    BOOST_CHECK_GT(wstats.find_value("cumulative_work").get_real(), 0.0);
    BOOST_CHECK(wstats.find_value("unpaid_weight").get_str() != "0");
    BOOST_CHECK_GT(
        wstats.find_value("newsletter_credits_usd_cents").get_real(), 0.0);
    BOOST_CHECK_EQUAL(
        wstats.find_value("subscription_unlocked").get_bool(), true);
}

BOOST_AUTO_TEST_CASE(multi_worker_coinbase_splitting_and_block_discovery) {
    const Config &config = GetConfig();
    const Consensus::Params &consensusParams =
        config.GetChainParams().GetConsensus();
    auto pool_ptr = node::GetMiningPool(m_node);
    auto &pool = *pool_ptr;
    pool.Reset();
    pool.Configure(*m_node.args, config);

    // Create two distinct miner addresses for reward splitting
    CKey keyA, keyB;
    keyA.MakeNewKey(true);
    keyB.MakeNewKey(true);
    const std::string addrA =
        NativeAddress(keyA);
    const std::string addrB =
        NativeAddress(keyB);

    const UniValue jobA = pool.GetMiningJobJSON(config, m_node, addrA);
    const UniValue jobB = pool.GetMiningJobJSON(config, m_node, addrB);

    const uint64_t jobA_id = jobA.find_value("job_id_num").getInt<uint64_t>();
    const uint64_t jobB_id = jobB.find_value("job_id_num").getInt<uint64_t>();
    const uint32_t prefixA = jobA.find_value("nonce_prefix").getInt<uint32_t>();
    const uint32_t prefixB = jobB.find_value("nonce_prefix").getInt<uint32_t>();
    const uint256 share_target =
        Uint256FromNumericHex(jobA.find_value("share_target").get_str());
    const uint256 net_target =
        Uint256FromNumericHex(jobA.find_value("network_target").get_str());

    CBlockHeader hdrA, hdrB;
    BOOST_REQUIRE(
        DecodeHexBlockHeader(hdrA, jobA.find_value("header_hex").get_str()));
    BOOST_REQUIRE(
        DecodeHexBlockHeader(hdrB, jobB.find_value("header_hex").get_str()));

    // Miner A submits 3 shares spaced by 5s (keeping share_target constant at initial)
    uint64_t cursorA = 1;
    for (int i = 0; i < 3; ++i) {
        SetMockTime(GetTime() + 5);
        pool.SetWorkerShareTarget(addrA, share_target, config);
        const uint64_t nonceA =
            FindShareNonce(hdrA, prefixA, share_target, net_target,
                           /*require_above_network_target=*/true, cursorA);
        cursorA = (nonceA & 0xFFFFFFFFFFULL) + 1;
        const auto resA = pool.SubmitShare(config, m_node, jobA_id, addrA,
                                           std::nullopt, nonceA);
        BOOST_REQUIRE(resA.accepted);
        BOOST_REQUIRE(!resA.block_found);
    }

    // Miner B submits 1 share with the same share_target
    SetMockTime(GetTime() + 5);
    pool.SetWorkerShareTarget(addrB, share_target, config);
    const uint64_t nonceB =
        FindShareNonce(hdrB, prefixB, share_target, net_target,
                       /*require_above_network_target=*/true, 1);
    const auto resB = pool.SubmitShare(config, m_node, jobB_id, addrB,
                                       std::nullopt, nonceB);
    BOOST_REQUIRE(resB.accepted);
    BOOST_REQUIRE(!resB.block_found);

    // Generate a new mining job and verify 75% / 25% coinbase output split
    const UniValue split_job = pool.GetMiningJobJSON(config, m_node, addrA);
    const UniValue &outputs = split_job.find_value("coinbase_outputs");
    BOOST_REQUIRE(outputs.isArray());
    BOOST_REQUIRE_GE(outputs.size(), 2U);

    int64_t satsA = 0;
    int64_t satsB = 0;
    int64_t totalPayout = 0;
    for (size_t i = 0; i < outputs.size(); ++i) {
        const int64_t val = outputs[i].find_value("value_sats").getInt<int64_t>();
        totalPayout += val;
        if (OutputPaysAddress(outputs[i], addrA)) {
            satsA += val;
        } else if (OutputPaysAddress(outputs[i], addrB)) {
            satsB += val;
        }
    }
    BOOST_CHECK_GT(satsA, 0);
    BOOST_CHECK_GT(satsB, 0);
    // A quarter of what the workers get to the lesser worker (an eighth of
    // each one's work is rounded up); the atoms the division leaves go to the
    // other.
    BOOST_CHECK_EQUAL(satsB, Share(pool.GetUnpaid().unpaid, AddressRoot(addrB),
                                   (satsA + satsB) * SATOSHI) /
                                 SATOSHI);
    BOOST_CHECK_CLOSE(double(satsB), double(satsA + satsB) / 4, 0.1);
    // The rest is the pool's default fee.
    const int64_t fee = node::MiningPoolManager::OperatorCommission(
                            totalPayout * SATOSHI, 500) /
                        SATOSHI;
    BOOST_CHECK_EQUAL(satsA + satsB + fee, totalPayout);

    // 5. Full block discovery: solve a network-target nonce on split_job and submit
    CBlockHeader split_hdr;
    BOOST_REQUIRE(DecodeHexBlockHeader(
        split_hdr, split_job.find_value("header_hex").get_str()));
    const uint64_t split_job_id =
        split_job.find_value("job_id_num").getInt<uint64_t>();
    const uint256 split_share_target =
        Uint256FromNumericHex(split_job.find_value("share_target").get_str());
    const uint256 split_net_target =
        Uint256FromNumericHex(split_job.find_value("network_target").get_str());

    const uint64_t block_nonce =
        FindShareNonce(split_hdr, prefixA, split_share_target, split_net_target,
                       /*require_above_network_target=*/false, 1);
    split_hdr.nNonce = block_nonce;
    const BlockHash expected_block_hash = split_hdr.GetHash();
    BOOST_REQUIRE(CheckProofOfWork(expected_block_hash, split_hdr.nBits,
                                   consensusParams));

    JSONRPCRequest solve_req;
    solve_req.context = &m_node;
    solve_req.strMethod = "submitminingshare";
    solve_req.params = UniValue(UniValue::VARR);
    solve_req.params.push_back(split_job_id);
    solve_req.params.push_back(addrA);
    solve_req.params.push_back(block_nonce);

    const UniValue solve_res = tableRPC.execute(config, solve_req);
    BOOST_CHECK_EQUAL(solve_res.find_value("accepted").get_bool(), true);
    BOOST_CHECK_EQUAL(solve_res.find_value("block_found").get_bool(), true);
    BOOST_CHECK_EQUAL(solve_res.find_value("block_hash").get_str(),
                      expected_block_hash.GetHex());

    // Verify the block was sealed and connected to the active regtest chain
    {
        LOCK(cs_main);
        const CBlockIndex *tip = m_node.chainman->ActiveTip();
        BOOST_REQUIRE(tip != nullptr);
        BOOST_CHECK_EQUAL(tip->nHeight, 101);
        BOOST_CHECK_EQUAL(tip->GetBlockHash(), expected_block_hash);
    }

    // Verify getpoolinfo reflects the newly discovered block
    JSONRPCRequest info_req;
    info_req.context = &m_node;
    info_req.strMethod = "getpoolinfo";
    info_req.params = UniValue(UniValue::VARR);
    const UniValue pool_info = tableRPC.execute(config, info_req);
    BOOST_CHECK_EQUAL(pool_info.find_value("blocks_found").getInt<uint64_t>(),
                      1U);
    // The block took the work it paid for; the rest is unpaid still.
    BOOST_CHECK_EQUAL(
        pool_info.find_value("unpaid_recipients").getInt<uint64_t>(), 2U);
    BOOST_CHECK(pool_info.find_value("unpaid_weight").get_str() != "0");
    BOOST_CHECK_EQUAL(pool_info.find_value("payout_round").getInt<uint64_t>(),
                      1U);
}

// Startup publication is per node. Neither an RPC-disabled nor an explicitly
// pool-disabled node instantiates the service; restarting creates fresh state.
BOOST_AUTO_TEST_CASE(node_owned_runtime_activation_and_isolation) {
    const Config &config = GetConfig();
    ArgsManager args_a, args_b;
    node::NodeContext a, b;
    a.args = &args_a;
    b.args = &args_b;
    // A started pool keeps its unpaid shares in its node's data directory.
    for (const auto &[args, name] : {std::pair{&args_a, "a"}, std::pair{&args_b, "b"}}) {
        const fs::path datadir = m_args.GetDataDirBase() / name;
        fs::create_directories(datadir);
        args->ForceSetArg("-datadir", fs::PathToString(datadir));
    }
    node::StartMiningPool(a, node::ConfigureMiningPool(a, config));
    BOOST_CHECK(!node::GetMiningPool(a));
    args_a.ForceSetArg("-server", "1");
    args_a.ForceSetArg("-miningpool", "0");
    node::StartMiningPool(a, node::ConfigureMiningPool(a, config));
    BOOST_CHECK(!node::GetMiningPool(a));

    JSONRPCRequest request;
    request.context = &a;
    request.strMethod = "getpoolinfo";
    request.params = UniValue(UniValue::VARR);
    BOOST_CHECK_EXCEPTION(
        tableRPC.execute(config, request), UniValue, [](const UniValue &error) {
            return error.find_value("code").getInt<int>() == RPC_MISC_ERROR &&
                   error.find_value("message").get_str() ==
                       "Built-in mining pool is disabled";
        });
    args_a.ForceSetArg("-miningpool", "1");
    BOOST_CHECK_EXCEPTION(tableRPC.execute(config, request), UniValue,
                          [](const UniValue &error) {
                              return error.find_value("message").get_str() ==
                                     "Built-in mining pool is unavailable";
                          });
    args_a.ForceSetArg("-pooladdress", NativeAddress(coinbaseKey));
    args_b.ForceSetArg("-pooladdress", NativeAddress(coinbaseKey));
    args_b.ForceSetArg("-server", "1");
    args_b.ForceSetArg("-pooltargetspacing", "17");
    node::StartMiningPool(a, node::ConfigureMiningPool(a, config));
    // Default on, without explicit -miningpool.
    node::StartMiningPool(b, node::ConfigureMiningPool(b, config));
    auto pa = node::GetMiningPool(a), pb = node::GetMiningPool(b);
    BOOST_REQUIRE(pa);
    BOOST_REQUIRE(pb);
    BOOST_CHECK(pa != pb);
    pa->SetWorkerShareTarget("isolated", Uint256FromNumericHex("1234"), config);
    pa->SetTargetSpacingSec(9);
    BOOST_CHECK_EQUAL(
        pa->GetPoolInfoJSON().find_value("active_workers").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(
        pb->GetPoolInfoJSON().find_value("active_workers").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(
        pb->GetPoolInfoJSON().find_value("target_spacing_sec").getInt<int>(), 17);
    BOOST_CHECK_EQUAL(tableRPC.execute(config, request)
                          .find_value("target_spacing_sec")
                          .getInt<int>(),
                      9);
    BOOST_CHECK_THROW(
        node::StartMiningPool(a, node::ConfigureMiningPool(a, config)),
        std::logic_error);
    node::InterruptMiningPool(a);
    BOOST_CHECK(!pa->IsEnabled());
    BOOST_CHECK(pb->IsEnabled());
    node::StopMiningPool(a);
    node::StopMiningPool(a); // Partial startup/shutdown is idempotent.
    BOOST_CHECK(!node::GetMiningPool(a));
    node::StartMiningPool(a, node::ConfigureMiningPool(a, config));
    BOOST_CHECK(node::GetMiningPool(a) != pa);
    BOOST_CHECK_EQUAL(node::GetMiningPool(a)
                          ->GetPoolInfoJSON()
                          .find_value("active_workers")
                          .getInt<int>(),
                      0);
    BOOST_CHECK_EQUAL(node::GetMiningPool(a)
                          ->GetPoolInfoJSON()
                          .find_value("target_spacing_sec")
                          .getInt<int>(),
                      5);
}

BOOST_AUTO_TEST_CASE(concurrent_jobs_shares_configuration_and_stats) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    const auto job = pool->GetMiningJobJSON(config, m_node, "concurrent");
    CBlockHeader header;
    BOOST_REQUIRE(
        DecodeHexBlockHeader(header, job.find_value("header_hex").get_str()));
    const auto share_target =
        Uint256FromNumericHex(job.find_value("share_target").get_str());
    const auto net_target =
        Uint256FromNumericHex(job.find_value("network_target").get_str());
    const auto nonce = FindShareNonce(
        header, job.find_value("nonce_prefix").getInt<uint32_t>(), share_target,
        net_target, true);
    const auto job_id = job.find_value("job_id_num").getInt<uint64_t>();
    std::atomic<bool> go{false};
    std::atomic<int> accepted{0}, duplicate{0}, errors{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) {
        threads.emplace_back([&] {
            while (!go.load())
                std::this_thread::yield();
            try {
                auto result = pool->SubmitShare(
                    config, m_node, job_id, "concurrent", std::nullopt, nonce);
                if (result.accepted)
                    ++accepted;
                else if (result.reason == "duplicate-share")
                    ++duplicate;
                else
                    ++errors;
            } catch (...) {
                ++errors;
            }
        });
    }
    threads.emplace_back([&] {
        while (!go.load())
            std::this_thread::yield();
        try {
            for (int i = 0; i < 20; ++i) {
                pool->GetMiningJobJSON(config, m_node, "concurrent-jobs");
                pool->GetWorkerStatsJSON("concurrent");
                pool->GetPoolInfoJSON();
            }
        } catch (...) {
            ++errors;
        }
    });
    threads.emplace_back([&] {
        while (!go.load())
            std::this_thread::yield();
        try {
            ArgsManager local;
            local.ForceSetArg("-pooltargetspacing", "5");
            for (int i = 0; i < 20; ++i) {
                try {
                    pool->Configure(local, config);
                    ++errors;
                } catch (const std::logic_error &error) {
                    if (std::string(error.what()) !=
                        "Mining pool configuration is frozen after first use") ++errors;
                }
                pool->SetTargetSpacingSec(5);
            }
        } catch (...) {
            ++errors;
        }
    });
    go = true;
    for (auto &thread : threads)
        thread.join();
    BOOST_CHECK_EQUAL(errors.load(), 0);
    BOOST_CHECK_EQUAL(accepted.load(), 1);
    BOOST_CHECK_EQUAL(duplicate.load(), 7);
    BOOST_CHECK_EQUAL(pool->GetPoolInfoJSON()
                          .find_value("total_accepted_shares")
                          .getInt<int>(),
                      1);
    BOOST_CHECK_EQUAL(
        pool->GetPoolInfoJSON().find_value("unpaid_recipients").getInt<int>(),
        1);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveHeight(),
                          100); // Share is deliberately not a block.
    }
}

BOOST_AUTO_TEST_CASE(concurrent_block_candidates_claim_submission_once) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    const auto job = pool->GetMiningJobJSON(config, m_node, "block-claim");
    CBlockHeader header;
    BOOST_REQUIRE(
        DecodeHexBlockHeader(header, job.find_value("header_hex").get_str()));
    const auto share_target =
        Uint256FromNumericHex(job.find_value("share_target").get_str());
    const auto net_target =
        Uint256FromNumericHex(job.find_value("network_target").get_str());
    const auto prefix = job.find_value("nonce_prefix").getInt<uint32_t>();
    const auto first_nonce =
        FindShareNonce(header, prefix, share_target, net_target, false);
    const auto second_nonce =
        FindShareNonce(header, prefix, share_target, net_target, false,
                       (first_nonce & 0xFFFFFFFFFFULL) + 1);
    const auto job_id = job.find_value("job_id_num").getInt<uint64_t>();
    std::future<lotus::v2::node::ShareSubmissionResult> first, second;
    {
        LOCK(cs_main);
        first = std::async(std::launch::async, [&] {
            return pool->SubmitShare(config, m_node, job_id, "block-claim",
                                     std::nullopt, first_nonce);
        });
        second = std::async(std::launch::async, [&] {
            return pool->SubmitShare(config, m_node, job_id, "block-claim",
                                     std::nullopt, second_nonce);
        });
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while ((pool->GetPoolInfoJSON()
                        .find_value("total_accepted_shares")
                        .getInt<int>() < 2 ||
                pool->GetPoolInfoJSON()
                        .find_value("active_operations")
                        .getInt<int>() != 1) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        BOOST_CHECK_EQUAL(pool->GetPoolInfoJSON()
                              .find_value("total_accepted_shares")
                              .getInt<int>(),
                          2);
        // Both shares are accounted for, but only the claimed block waits on
        // cs_main.
        BOOST_CHECK_EQUAL(pool->GetPoolInfoJSON()
                              .find_value("active_operations")
                              .getInt<int>(),
                          1);
        BOOST_CHECK_EQUAL(
            pool->GetPoolInfoJSON().find_value("blocks_found").getInt<int>(),
            0);
    }
    const auto a = first.get(), b = second.get();
    BOOST_CHECK(a.accepted);
    BOOST_CHECK(b.accepted);
    // One of them is the block. Its sender is told so, unless the other
    // share's thread had the block to submit (ReleaseHeld).
    BOOST_CHECK(!(a.block_found && b.block_found));
    BOOST_CHECK_EQUAL(
        pool->GetPoolInfoJSON().find_value("blocks_found").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(
        pool->GetPoolInfoJSON().find_value("payout_round").getInt<int>(), 1);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveHeight(), 101);
        const BlockHash tip = m_node.chainman->ActiveTip()->GetBlockHash();
        BOOST_CHECK(tip == a.share_hash || tip == b.share_hash);
        BOOST_CHECK(!a.block_found || tip == a.block_hash);
        BOOST_CHECK(!b.block_found || tip == b.block_hash);
    }
}

// Hold cs_main so a real job request remains in flight. Stop must wait for it,
// while new requests are rejected, without acquiring cs_main under the pool
// lock.
BOOST_AUTO_TEST_CASE(shutdown_drains_node_dependent_work) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    std::future<UniValue> job;
    std::future<void> stop;
    {
        LOCK(cs_main);
        job = std::async(std::launch::async, [&] {
            return pool->GetMiningJobJSON(config, m_node, "draining");
        });
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (pool->GetPoolInfoJSON()
                       .find_value("active_operations")
                       .getInt<int>() == 0 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        BOOST_CHECK_EQUAL(pool->GetPoolInfoJSON()
                              .find_value("active_operations")
                              .getInt<int>(),
                          1);
        BOOST_CHECK_THROW(pool->Reset(), std::logic_error);
        node::InterruptMiningPool(m_node);
        stop = std::async(std::launch::async,
                          [&] { node::StopMiningPool(m_node); });
        BOOST_CHECK(stop.wait_for(std::chrono::milliseconds(50)) ==
                    std::future_status::timeout);
        BOOST_CHECK_THROW(pool->GetMiningJobJSON(config, m_node, "late"),
                          std::runtime_error);
    }
    BOOST_CHECK(!job.get().isNull());
    stop.get();
    BOOST_CHECK(!node::GetMiningPool(m_node));
    BOOST_CHECK(!pool->IsEnabled());
    BOOST_CHECK_EQUAL(
        pool->GetPoolInfoJSON().find_value("active_operations").getInt<int>(),
        0);
    BOOST_CHECK_THROW(
        pool->SubmitShare(config, m_node, 1, "late", std::nullopt, 0),
        std::runtime_error);
}

// A block is Header || transaction_count:u32 || Bytes(Tx)[count], where
// Bytes() is a CompactSize length and the bytes, and the header's size is
// the exact encoded length of the block.
BOOST_AUTO_TEST_CASE(unsolved_block_uses_p04_framing) {
    const Config &config = GetConfig();
    JSONRPCRequest req;
    req.context = &m_node;
    req.strMethod = "getrawunsolvedblock";
    req.params = UniValue(UniValue::VARR);
    req.params.push_back(NativeAddress(coinbaseKey));
    const UniValue res = tableRPC.execute(config, req);
    const std::vector<uint8_t> wire = ParseHex(res.find_value("blockhex").get_str());
    BOOST_REQUIRE(wire.size() > lotus::v2::HEADER_SIZE + 4);
    CBlockHeader header;
    BOOST_REQUIRE(DecodeHexBlockHeader(
        header, HexStr(Span{wire}.first(lotus::v2::HEADER_SIZE))));
    BOOST_CHECK_EQUAL(header.GetSize(), wire.size());
    size_t pos = lotus::v2::HEADER_SIZE;
    const uint32_t count = ReadLE32(wire.data() + pos);
    pos += 4;
    BOOST_CHECK_EQUAL(count, 1U);
    for (uint32_t i = 0; i < count && pos < wire.size(); ++i) {
        SpanReader frame{Span{wire}.subspan(pos)};
        const uint64_t len = ReadCompactSize(frame);
        pos += GetSizeOfCompactSize(len) + len;
    }
    BOOST_CHECK_EQUAL(pos, wire.size());
}

// More workers than a coinbase has outputs: a block pays for the oldest
// unpaid shares and takes them, a reorganisation puts them back, and a pool
// started again has what the first had.
BOOST_AUTO_TEST_CASE(unpaid_shares_follow_the_chain) {
    using lotus::v2::node::PoolJob;
    using lotus::v2::node::PoolPayee;
    using lotus::v2::node::PoolUnpaid;
    using lotus::v2::node::PoolWork;
    using lotus::v2::node::PoolWorker;
    using lotus::v2::node::RestorePoolWork;
    using lotus::v2::node::TakePoolWork;
    const Config &config = GetConfig();
    auto pool_ptr = node::GetMiningPool(m_node);
    auto &pool = *pool_ptr;
    ChainstateManager &chainman = *m_node.chainman;

    const auto share = [&](const std::string &address, bool block) {
        PoolJob job;
        PoolWorker worker;
        if (block) {
            // The pool's blocks here follow one another directly.
            LetRealTimeTargetPass();
        }
        pool.GetMiningJobJSON(config, m_node, address, &job, &worker);
        const uint64_t nonce =
            FindShareNonce(job.header_134, worker.nonce_prefix,
                           worker.share_target, job.network_target, !block);
        const auto result = pool.SubmitShare(config, m_node, job.job_id,
                                             address, std::nullopt, nonce);
        BOOST_REQUIRE(result.accepted);
        BOOST_REQUIRE_EQUAL(result.block_found, block);
        return job;
    };
    const auto tip = [&] {
        return WITH_LOCK(cs_main, return chainman.ActiveTip());
    };
    const auto with = [](PoolUnpaid unpaid, const std::vector<PoolWork> &work) {
        RestorePoolWork(unpaid, work);
        return unpaid;
    };

    const size_t workers = 230;
    std::vector<std::string> addresses;
    for (size_t i = 0; i < workers; ++i) {
        CKey key;
        key.MakeNewKey(true);
        addresses.push_back(NativeAddress(key));
        share(addresses.back(), /*block=*/false);
    }
    const PoolUnpaid before = pool.GetUnpaid().unpaid;
    BOOST_CHECK_EQUAL(before.work.size(), workers);
    const UniValue info = pool.GetPoolInfoJSON();
    BOOST_CHECK_EQUAL(info.find_value("unpaid_recipients").getInt<uint64_t>(),
                      workers);
    BOOST_CHECK_EQUAL(info.find_value("unpaid_weight").get_str(),
                      util::ToString(before.weight));

    // What the statistics say the next block pays each worker.
    std::map<PoolPayee, Amount> expected;
    for (const std::string &address : addresses) {
        const UniValue stats = pool.GetWorkerStatsJSON(address);
        const PoolPayee payee = AddressRoot(address);
        uint64_t weight = 0;
        for (const auto &[round, round_weight] : before.work.at(payee)) {
            weight += round_weight;
        }
        BOOST_CHECK_EQUAL(stats.find_value("unpaid_weight").get_str(),
                          util::ToString(weight));
        const int64_t atoms =
            stats.find_value("expected_payment_sats").getInt<int64_t>();
        BOOST_CHECK_EQUAL(stats.find_value("paid_next_block").get_bool(),
                          atoms > 0);
        if (atoms > 0) {
            expected[payee] = atoms * SATOSHI;
        }
    }

    // What a job pays, having checked its coinbase: the workers whose work
    // it takes, the worker reward exactly.
    const auto payments = [&](const PoolJob &job) {
        std::map<PoolPayee, Amount> paid;
        Amount total = Amount::zero();
        std::set<PoolPayee> worked;
        for (const PoolWork &item : job.work) {
            worked.insert(item.payee);
        }
        for (const CTxOut &out : job.coinbase_tx->vout) {
            if (worked.count(out.vBranches.at(0))) {
                BOOST_CHECK(paid.emplace(out.vBranches.at(0), out.nValue).second);
                total += out.nValue;
            }
        }
        BOOST_CHECK_EQUAL(paid.size(), worked.size());
        BOOST_CHECK(total == job.worker_reward);
        BOOST_CHECK(job.worker_reward + job.operator_commission ==
                    job.block_reward);
        BOOST_CHECK_LE(::GetSerializeSize(*job.coinbase_tx),
                       lotus::v2::MAX_COINBASE_BYTES);
        BOOST_CHECK_LE(job.coinbase_tx->vout.size(), lotus::v2::MAX_TX_OUTPUTS);
        return paid;
    };

    // The pool's first block pays what the statistics said, and takes the
    // work it pays for. The share that found it is unpaid work too.
    const PoolJob first_job = share(addresses[0], /*block=*/true);
    const CBlockIndex *first = tip();
    BOOST_CHECK(payments(first_job) == expected);
    BOOST_CHECK(!expected.empty());
    BOOST_CHECK_LT(expected.size(), workers);
    const auto after_first = pool.GetUnpaid();
    BOOST_CHECK_EQUAL(after_first.round, 1U);
    BOOST_REQUIRE_EQUAL(after_first.applied.size(), 1U);
    BOOST_CHECK(after_first.applied[0].hash == first->GetBlockHash());
    BOOST_CHECK(after_first.applied[0].work == first_job.work);
    BOOST_CHECK(after_first.applied[0].taken == first_job.work);
    BOOST_CHECK(after_first.pending.empty());
    {
        PoolUnpaid rest = with(after_first.unpaid, first_job.work);
        std::vector<PoolWork> all;
        for (const auto &[payee, rounds] : before.work) {
            for (const auto &[round, weight] : rounds) {
                all.push_back({payee, round, weight});
            }
        }
        TakePoolWork(rest, all);
        BOOST_CHECK_EQUAL(rest.work.size(), 1U);
        BOOST_CHECK(rest.work.count(AddressRoot(addresses[0])));
    }

    // A block somebody else finds changes nothing.
    CreateAndProcessBlock({}, CScript() << OP_TRUE);
    pool.SyncUnpaid(chainman);
    BOOST_CHECK(pool.GetUnpaid().unpaid == after_first.unpaid);

    // The pool's next block pays for other work: no share is paid twice.
    const PoolJob second_job = share(addresses[2], /*block=*/true);
    const CBlockIndex *second = tip();
    payments(second_job);
    BOOST_CHECK(!second_job.work.empty());
    {
        // All of it was unpaid after the first block.
        PoolUnpaid scratch = after_first.unpaid;
        BOOST_CHECK(TakePoolWork(scratch, second_job.work) == second_job.work);
    }
    const auto after_second = pool.GetUnpaid();
    BOOST_CHECK_EQUAL(after_second.round, 2U);

    // The second pool block is reorganised out, then the first: their work
    // is unpaid again.
    BlockValidationState state;
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(
        state, const_cast<CBlockIndex *>(second)));
    pool.SyncUnpaid(chainman);
    const PoolUnpaid without_second = with(after_second.unpaid, second_job.work);
    BOOST_CHECK(pool.GetUnpaid().unpaid == without_second);
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(
        state, const_cast<CBlockIndex *>(first)));
    pool.SyncUnpaid(chainman);
    BOOST_CHECK(pool.GetUnpaid().unpaid == with(without_second, first_job.work));
    BOOST_CHECK(pool.GetUnpaid().applied.empty());
    // A job on the shorter chain is worked out from the unpaid work of
    // that chain.
    PoolJob replay;
    pool.GetMiningJobJSON(config, m_node, addresses[0], &replay);
    payments(replay);

    // The chain returns to both blocks.
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().ResetBlockFailureFlags(
            const_cast<CBlockIndex *>(first));
    }
    BOOST_REQUIRE(chainman.ActiveChainstate().ActivateBestChain(state));
    BOOST_REQUIRE(tip() == second);
    pool.SyncUnpaid(chainman);
    BOOST_CHECK(pool.GetUnpaid().unpaid == after_second.unpaid);
    BOOST_CHECK_EQUAL(pool.GetUnpaid().applied.size(), 2U);

    // A new pool on the same data directory has the same unpaid work, and
    // still follows the chain below its tip.
    const fs::path path = node::PoolUnpaidPath(*m_node.args);
    node::MiningPoolManager restarted;
    restarted.Configure(*m_node.args, config, path);
    BOOST_CHECK(restarted.GetUnpaid().unpaid == after_second.unpaid);
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(
        state, const_cast<CBlockIndex *>(second)));
    restarted.SyncUnpaid(chainman);
    BOOST_CHECK(restarted.GetUnpaid().unpaid == without_second);
    node::MiningPoolManager again;
    again.Configure(*m_node.args, config, path);
    BOOST_CHECK(again.GetUnpaid().unpaid == without_second);
}

/**
 * The pool with the real time target on. The tip was received at
 * `tip_received` and every block before it an hour earlier, so that the
 * target depends on the time since the tip alone: on regtest it is below the
 * proof of work limit for the first 22 seconds.
 */
struct MiningPoolRttSetup : MiningPoolTestSetup {
    using PoolJob = lotus::v2::node::PoolJob;
    using PoolWorker = lotus::v2::node::PoolWorker;

    const Config &config{GetConfig()};
    const Consensus::Params &params{config.GetChainParams().GetConsensus()};
    std::shared_ptr<node::MiningPoolManager> pool{
        node::GetMiningPool(m_node)};
    int64_t tip_received;

    MiningPoolRttSetup() {
        m_node.args->ForceSetArg("-enablertt", "1");
        LOCK(cs_main);
        CBlockIndex *index = m_node.chainman->ActiveTip();
        tip_received = index->GetBlockTime();
        index->nTimeReceived = tip_received;
        for (index = index->pprev; index; index = index->pprev) {
            index->nTimeReceived = tip_received - 3600;
        }
        SetMockTime(tip_received);
    }

    const CBlockIndex *Tip() {
        return WITH_LOCK(cs_main, return m_node.chainman->ActiveTip());
    }

    /**
     * The oracle: what the node's block policy itself says of a block with
     * this hash and header time built on the tip, were its header received
     * at `now`. False is a block the node parks.
     */
    bool PolicyAllows(const BlockHash &hash, int64_t block_time, int64_t now) {
        LOCK(cs_main);
        CBlockIndex index;
        index.pprev = m_node.chainman->ActiveTip();
        index.nHeight = index.pprev->nHeight + 1;
        index.phashBlock = &hash;
        index.nTime = block_time;
        index.nTimeReceived = now;
        BlockPolicyValidationState state;
        return RTTPolicy(params, index)(state);
    }

    //! Seconds after the tip at which the policy first allows the block.
    int64_t AllowedAfter(const BlockHash &hash, int64_t block_time) {
        for (int64_t after = 0; after < 60; ++after) {
            if (PolicyAllows(hash, block_time, tip_received + after)) {
                return after;
            }
        }
        BOOST_FAIL("The policy never allows the block");
        return 0;
    }

    struct Work {
        std::string address;
        PoolJob job;
        PoolWorker worker;
        int64_t block_time;
    };

    //! A job for a worker of its own.
    Work NewWork() {
        Work work;
        CKey key;
        key.MakeNewKey(true);
        work.address = NativeAddress(key);
        pool->GetMiningJobJSON(config, m_node, work.address, &work.job,
                               &work.worker);
        work.block_time = work.job.header_134.GetBlockTime();
        return work;
    }

    //! A nonce of the job whose hash is a share and satisfies `wanted`.
    std::pair<uint64_t, BlockHash>
    NonceWhere(const Work &work,
               const std::function<bool(const BlockHash &, bool)> &wanted) {
        CBlockHeader header = work.job.header_134;
        const uint64_t base = uint64_t(work.worker.nonce_prefix) << 40;
        for (uint64_t local = 1; local < 200000; ++local) {
            header.nNonce = base | local;
            const BlockHash hash = header.GetHash();
            if (HashMeetsTarget(hash, work.worker.share_target) &&
                wanted(hash,
                       HashMeetsTarget(hash, work.job.network_target))) {
                return {header.nNonce, hash};
            }
        }
        BOOST_FAIL("No nonce found");
        return {0, BlockHash()};
    }

    lotus::v2::node::ShareSubmissionResult Submit(const Work &work,
                                                  uint64_t nonce) {
        const auto result = pool->SubmitShare(
            config, m_node, work.job.job_id, work.address, std::nullopt, nonce);
        BOOST_REQUIRE(result.accepted);
        return result;
    }

    //! Whether nothing about the unpaid work or the pool's blocks changed.
    static bool Same(const lotus::v2::node::PoolUnpaidState &a,
                     const lotus::v2::node::PoolUnpaidState &b) {
        return a.round == b.round && a.unpaid == b.unpaid &&
               a.applied.size() == b.applied.size() &&
               a.pending.size() == b.pending.size();
    }

    bool BlockHeld() {
        return pool->GetPoolInfoJSON().find_value("block_held").get_bool();
    }
    uint64_t BlocksFound() {
        return pool->GetPoolInfoJSON()
            .find_value("blocks_found")
            .getInt<uint64_t>();
    }
};

// A share that is a block by nBits, found before the real time target has
// grown to its hash, is not submitted: the node would park it. It is
// submitted in the very second the node's policy allows it, and not before.
BOOST_FIXTURE_TEST_CASE(rtt_block_found_too_soon_is_held_then_released,
                        MiningPoolRttSetup) {
    SetMockTime(tip_received + 10);
    const CBlockIndex *parent = Tip();
    const Work work = NewWork();
    // A block the policy still parks five seconds from now.
    const auto [nonce, hash] =
        NonceWhere(work, [&](const BlockHash &h, bool block) {
            return block &&
                   !PolicyAllows(h, work.block_time, tip_received + 15);
        });
    const int64_t allowed_after = AllowedAfter(hash, work.block_time);
    BOOST_CHECK_GT(allowed_after, 15);
    BOOST_CHECK_LE(allowed_after, 23);

    const auto result = Submit(work, nonce);
    // The worker's share counts as any share does.
    BOOST_CHECK(!result.block_found);
    BOOST_CHECK_EQUAL(result.accepted_shares, 1U);
    const auto held = pool->GetUnpaid();
    BOOST_CHECK_GT(held.unpaid.weight, 0U);
    // The pool has not found a block, and says one is waiting.
    BOOST_CHECK(BlockHeld());
    BOOST_CHECK_EQUAL(BlocksFound(), 0U);
    BOOST_CHECK(held.pending.empty());
    BOOST_CHECK(held.applied.empty());
    BOOST_CHECK(Tip() == parent);

    for (int64_t after = 11; after <= allowed_after; ++after) {
        SetMockTime(tip_received + after);
        pool->ReleaseHeldBlock(m_node);
        if (after < allowed_after) {
            BOOST_REQUIRE(!PolicyAllows(hash, work.block_time, GetTime()));
            BOOST_REQUIRE(Tip() == parent);
            BOOST_REQUIRE(BlockHeld());
            BOOST_REQUIRE(Same(pool->GetUnpaid(), held));
        }
    }
    // Released: the block is the tip, with a receive time the policy allows.
    const CBlockIndex *tip = Tip();
    BOOST_REQUIRE(tip->GetBlockHash() == hash);
    BOOST_CHECK(tip->pprev == parent);
    BOOST_CHECK_EQUAL(tip->GetHeaderReceivedTime(),
                      tip_received + allowed_after);
    {
        LOCK(cs_main);
        BlockPolicyValidationState state;
        BOOST_CHECK(RTTPolicy(params, *tip)(state));
    }
    BOOST_CHECK(!BlockHeld());
    BOOST_CHECK_EQUAL(BlocksFound(), 1U);
    BOOST_CHECK_EQUAL(pool->GetWorkerStatsJSON(work.address)
                          .find_value("worker_blocks_found")
                          .getInt<uint64_t>(),
                      1U);
    const auto after_block = pool->GetUnpaid();
    BOOST_REQUIRE_EQUAL(after_block.applied.size(), 1U);
    BOOST_CHECK(after_block.applied[0].hash == hash);
    BOOST_CHECK(after_block.pending.empty());
    BOOST_CHECK_EQUAL(after_block.round, 1U);
}

// A block that the policy allows when it is found is submitted at once.
BOOST_FIXTURE_TEST_CASE(rtt_block_the_policy_allows_is_submitted_at_once,
                        MiningPoolRttSetup) {
    SetMockTime(tip_received + 10);
    const Work work = NewWork();
    const auto [nonce, hash] =
        NonceWhere(work, [&](const BlockHash &h, bool block) {
            return block && PolicyAllows(h, work.block_time, GetTime());
        });
    // The target constrains at this time: most blocks by nBits fail it.
    BOOST_CHECK(GetRTTWorkRequiredForBlock(params, Tip(), work.block_time,
                                           GetTime())
                    .has_value());
    const auto result = Submit(work, nonce);
    BOOST_CHECK(result.block_found);
    BOOST_CHECK(result.block_hash == hash);
    BOOST_CHECK(Tip()->GetBlockHash() == hash);
    BOOST_CHECK(!BlockHeld());
    BOOST_CHECK_EQUAL(BlocksFound(), 1U);
    BOOST_CHECK_EQUAL(pool->GetUnpaid().applied.size(), 1U);
}

// The node looks at held blocks every second, on a thread of its own. A
// block that thread submits for a worker is still the worker's find: the
// worker who sent it is told it is a block.
BOOST_FIXTURE_TEST_CASE(rtt_a_block_is_reported_to_its_finder_whoever_submits,
                        MiningPoolRttSetup) {
    std::atomic<bool> done{false};
    std::thread scheduler([&] {
        while (!done) pool->ReleaseHeldBlock(m_node);
    });
    constexpr int BLOCKS = 100;
    int reported = 0;
    int joined = 0;
    for (int i = 0; i < BLOCKS; ++i) {
        SetMockTime(GetTime() + 600);
        const Work work = NewWork();
        const auto [nonce, hash] =
            NonceWhere(work, [&](const BlockHash &h, bool block) {
                return block && PolicyAllows(h, work.block_time, GetTime());
            });
        const auto result = Submit(work, nonce);
        reported += result.block_found && result.block_hash == hash;
        // Whichever thread submitted it, the block is on the chain soon.
        for (int wait = 0; wait < 1000 && Tip()->GetBlockHash() != hash;
             ++wait) {
            UninterruptibleSleep(std::chrono::milliseconds{1});
        }
        joined += Tip()->GetBlockHash() == hash;
    }
    done = true;
    scheduler.join();
    BOOST_CHECK_EQUAL(joined, BLOCKS);
    BOOST_CHECK_EQUAL(reported, BLOCKS);
    BOOST_CHECK_EQUAL(BlocksFound(), uint64_t(BLOCKS));
}

// The node submits a held block when its second comes, as the pool started
// with the node does it. Submitting a block can wait for the validation
// queue, which only the scheduler's thread serves: a submission there with
// more than ten callbacks pending waits for itself, holding the chainstate
// lock, and the node stops following the chain. So the block is never
// submitted on the scheduler's thread.
BOOST_FIXTURE_TEST_CASE(rtt_a_held_block_is_not_submitted_by_the_scheduler,
                        MiningPoolRttSetup) {
    node::StopMiningPool(m_node);
    m_node.args->ForceSetArg("-server", "1");
    m_node.args->ForceSetArg("-miningpool", "1");
    node::StartMiningPool(m_node, node::ConfigureMiningPool(m_node, config));
    pool = node::GetMiningPool(m_node);
    BOOST_REQUIRE(pool);

    SetMockTime(tip_received + 10);
    const Work work = NewWork();
    const auto [nonce, hash] =
        NonceWhere(work, [&](const BlockHash &h, bool block) {
            return block &&
                   !PolicyAllows(h, work.block_time, tip_received + 15);
        });
    const int64_t allowed_after = AllowedAfter(hash, work.block_time);
    BOOST_CHECK(!Submit(work, nonce).block_found);
    BOOST_REQUIRE(BlockHeld());

    // Where the block is checked: the thread that submits it.
    struct Checked final : CValidationInterface {
        BlockHash hash;
        std::promise<std::thread::id> where;
        std::atomic<bool> seen{false};
        void BlockChecked(const CBlock &block,
                          const BlockValidationState &) override {
            if (block.GetHash() == hash && !seen.exchange(true)) {
                where.set_value(std::this_thread::get_id());
            }
        }
    };
    auto checked = std::make_shared<Checked>();
    checked->hash = hash;
    auto where = checked->where.get_future();
    m_node.validation_signals->RegisterSharedValidationInterface(checked);

    std::promise<std::thread::id> scheduler_thread;
    m_node.scheduler->scheduleFromNow(
        [&] { scheduler_thread.set_value(std::this_thread::get_id()); },
        std::chrono::milliseconds{0});
    const std::thread::id scheduler_id =
        scheduler_thread.get_future().get();

    // Its second comes, and nothing but the node's clock releases it.
    SetMockTime(tip_received + allowed_after);
    const bool submitted = where.wait_for(std::chrono::seconds{30}) ==
                           std::future_status::ready;
    m_node.validation_signals->UnregisterSharedValidationInterface(checked);
    BOOST_REQUIRE(submitted);
    BOOST_CHECK(where.get() != scheduler_id);
    // The pool's thread connects the block and counts it afterwards, so the
    // tip can move before the count does: wait for both.
    for (int wait = 0;
         wait < 5000 && (Tip()->GetBlockHash() != hash || BlocksFound() == 0);
         ++wait) {
        UninterruptibleSleep(std::chrono::milliseconds{1});
    }
    BOOST_CHECK(Tip()->GetBlockHash() == hash);
    BOOST_CHECK_EQUAL(BlocksFound(), 1U);
}

/** A held block, and the pool that has it stopping at any step as in a crash. */
struct HeldBlockCrashSetup : MiningPoolRttSetup {
    using Point = node::MiningPoolManager::HeldPoint;
    struct Crash {};

    const fs::path unpaid_path{node::PoolUnpaidPath(*m_node.args)};
    const fs::path held_dir{unpaid_path.parent_path() /
                            node::MiningPoolManager::HELD_BLOCKS_DIRNAME};
    std::optional<Work> work;
    BlockHash hash;
    int64_t allowed_after{0};

    fs::path HeldPath() const {
        return held_dir / fs::u8path(hash.ToString() + ".dat");
    }

    //! The chain without the last block, as on disk after a kill.
    void LoseTip() {
        CBlockIndex *tip =
            WITH_LOCK(cs_main, return m_node.chainman->ActiveTip());
        Chainstate &chainstate = WITH_LOCK(
            cs_main, return std::ref(m_node.chainman->ActiveChainstate()));
        BlockValidationState state;
        BOOST_REQUIRE(chainstate.InvalidateBlock(state, tip));
        WITH_LOCK(cs_main, chainstate.ResetBlockFailureFlags(tip));
        BOOST_REQUIRE(Tip() == tip->pprev);
    }

    //! The pool as a new process has it: from the two files alone.
    void Restart() {
        pool = std::make_shared<node::MiningPoolManager>();
        pool->Configure(*m_node.args, config, unpaid_path);
        std::atomic_store(&m_node.mining_pool, pool);
    }

    //! The node after a crash does not know when it received any block.
    void ForgetReceiveTimes() {
        LOCK(cs_main);
        for (CBlockIndex *index = m_node.chainman->ActiveTip(); index;
             index = index->pprev) {
            index->nTimeReceived = 0;
        }
    }

    void CrashAt(std::optional<Point> crash) {
        pool->SetHeldBlockHook([crash](Point point) {
            if (point == crash) throw Crash{};
        });
    }

    //! A block that takes another worker's unpaid work, ten seconds after
    //! the tip, which must wait to the 16th or later. Returns its nonce.
    uint64_t FindBlock() {
        SetMockTime(tip_received + 10);
        const Work other = NewWork();
        Submit(other, NonceWhere(other, [](const BlockHash &, bool block) {
                          return !block;
                      }).first);
        work = NewWork();
        BOOST_REQUIRE(!work->job.work.empty());
        const auto [nonce, found] =
            NonceWhere(*work, [&](const BlockHash &h, bool block) {
                return block &&
                       !PolicyAllows(h, work->block_time, tip_received + 15);
            });
        hash = found;
        allowed_after = AllowedAfter(hash, work->block_time);
        return nonce;
    }

    //! Hold such a block, and stop and start the node cleanly.
    void HoldAndRestart() {
        const uint64_t nonce = FindBlock();
        Submit(*work, nonce);
        BOOST_REQUIRE(BlockHeld());
        pool->Stop();
        Restart();
    }

    //! The block is the tip, and took its work once: what the same shares
    //! and block give a pool that did not crash.
    void CheckPaidOnce(const lotus::v2::node::PoolUnpaidState &before) {
        BOOST_CHECK(Tip()->GetBlockHash() == hash);
        BOOST_CHECK(!BlockHeld());
        for (const bool again : {false, true}) {
            if (again) {
                Restart();
                pool->ReleaseHeldBlock(m_node);
                BOOST_CHECK(Tip()->GetBlockHash() == hash);
                BOOST_CHECK(fs::is_empty(held_dir));
            }
            pool->SyncUnpaid(*m_node.chainman);
            const auto after = pool->GetUnpaid();
            BOOST_CHECK_EQUAL(after.round, 1U);
            BOOST_CHECK(after.pending.empty());
            BOOST_REQUIRE_EQUAL(after.applied.size(), 1U);
            BOOST_CHECK(after.applied[0].hash == hash);
            auto expected = before.unpaid;
            BOOST_CHECK(!lotus::v2::node::TakePoolWork(expected, work->job.work)
                             .empty());
            BOOST_CHECK(after.unpaid == expected);
        }
    }
};

// The block and the time it may be submitted are on disk before it waits,
// and a node that comes back submits it then, not earlier, though it no
// longer knows when it received the parent.
BOOST_FIXTURE_TEST_CASE(held_block_outlives_a_crash, HeldBlockCrashSetup) {
    HoldAndRestart();
    BOOST_REQUIRE(BlockHeld());
    BOOST_REQUIRE(fs::exists(HeldPath()));
    const auto before = pool->GetUnpaid();
    ForgetReceiveTimes();
    BOOST_CHECK(PolicyAllows(hash, work->block_time, tip_received + 10));
    for (int64_t after = 10; after < allowed_after; ++after) {
        SetMockTime(tip_received + after);
        pool->ReleaseHeldBlock(m_node);
        BOOST_REQUIRE(BlockHeld());
        BOOST_REQUIRE(Tip()->GetBlockHash() != hash);
    }
    SetMockTime(tip_received + allowed_after);
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK_EQUAL(BlocksFound(), 1U);
    CheckPaidOnce(before);
}

// A crash while the file is written leaves no file, or an unfinished one
// beside it: the block is lost, and the pool starts and works.
BOOST_FIXTURE_TEST_CASE(held_block_crash_before_it_is_saved,
                        HeldBlockCrashSetup) {
    const uint64_t nonce = FindBlock();
    CrashAt(Point::FOUND);
    BOOST_CHECK_THROW(Submit(*work, nonce), Crash);
    BOOST_CHECK(fs::is_empty(held_dir));
    std::ofstream{held_dir / "unfinished.dat.12ab"} << "x";
    Restart();
    BOOST_CHECK(fs::is_empty(held_dir));
    BOOST_CHECK(!BlockHeld());
    BOOST_CHECK(pool->IsEnabled());
}

// A crash once the file is there, before anyone is told the block waits.
BOOST_FIXTURE_TEST_CASE(held_block_crash_after_it_is_saved,
                        HeldBlockCrashSetup) {
    const uint64_t nonce = FindBlock();
    CrashAt(Point::SAVED);
    BOOST_CHECK_THROW(Submit(*work, nonce), Crash);
    Restart();
    BOOST_REQUIRE(BlockHeld());
    const auto before = pool->GetUnpaid();
    SetMockTime(tip_received + 60);
    pool->ReleaseHeldBlock(m_node);
    CheckPaidOnce(before);
}

// A lower hash on the same tip takes the block's place, and its file's.
BOOST_FIXTURE_TEST_CASE(held_block_replaced_leaves_one_file,
                        HeldBlockCrashSetup) {
    const uint64_t first = FindBlock();
    Submit(*work, first);
    BOOST_REQUIRE(fs::exists(HeldPath()));
    const auto [nonce, lower] =
        NonceWhere(*work, [&](const BlockHash &h, bool block) {
            return block && h < hash &&
                   !PolicyAllows(h, work->block_time, tip_received + 10);
        });
    Submit(*work, nonce);
    BOOST_CHECK(!fs::exists(HeldPath()));
    hash = lower;
    BOOST_CHECK(fs::exists(HeldPath()));
}

// A crash at each step of the submission: the next start finishes it, and the
// miners' work is taken once.
template <node::MiningPoolManager::HeldPoint POINT>
struct HeldBlockSubmitCrash : HeldBlockCrashSetup {
    void Run() {
        HoldAndRestart();
        CrashAt(POINT);
        const auto before = pool->GetUnpaid();
        BOOST_CHECK_GT(before.unpaid.weight, 0U);
        SetMockTime(tip_received + allowed_after);
        BOOST_CHECK_THROW(pool->ReleaseHeldBlock(m_node), Crash);
        BOOST_REQUIRE(fs::exists(HeldPath()));
        BOOST_CHECK_EQUAL(Tip()->GetBlockHash() == hash,
                          POINT != Point::RECORDED);
        Restart();
        pool->ReleaseHeldBlock(m_node);
        CheckPaidOnce(before);
    }
};
BOOST_FIXTURE_TEST_CASE(held_block_crash_after_its_record,
                        HeldBlockSubmitCrash<
                            node::MiningPoolManager::HeldPoint::RECORDED>) {
    Run();
}
BOOST_FIXTURE_TEST_CASE(held_block_crash_after_its_submission,
                        HeldBlockSubmitCrash<
                            node::MiningPoolManager::HeldPoint::SUBMITTED>) {
    Run();
}

// The node writes its chain to disk only now and then. Killed after the block
// joined the chain, it comes back without it, and submits it again. Buried deep
// enough, the block needs no file.
BOOST_FIXTURE_TEST_CASE(held_block_crash_before_the_chain_is_on_disk,
                        HeldBlockCrashSetup) {
    HoldAndRestart();
    const auto before = pool->GetUnpaid();
    SetMockTime(tip_received + allowed_after);
    pool->ReleaseHeldBlock(m_node);
    BOOST_REQUIRE(Tip()->GetBlockHash() == hash);
    BOOST_CHECK(fs::exists(HeldPath()));
    LoseTip();
    Restart();
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(fs::exists(HeldPath()));
    mineBlocks(lotus::v2::node::POOL_REORG_DEPTH - 1);
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(fs::exists(HeldPath()));
    mineBlocks(1);
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(fs::is_empty(held_dir));
    pool->SyncUnpaid(*m_node.chainman);
    BOOST_CHECK_EQUAL(pool->GetUnpaid().round, before.round + 1);
}

// After a restart the block waits for a chain that is still below it, whatever
// the pool finds meanwhile, and is dropped, with its file, once another block
// has its place.
BOOST_FIXTURE_TEST_CASE(held_block_and_the_chain_after_a_restart,
                        HeldBlockCrashSetup) {
    HoldAndRestart();
    CBlockIndex *parent =
        WITH_LOCK(cs_main, return m_node.chainman->ActiveTip());
    ForgetReceiveTimes();
    SetMockTime(tip_received + 60);
    BlockValidationState state;
    Chainstate &chainstate =
        WITH_LOCK(cs_main, return std::ref(m_node.chainman->ActiveChainstate()));
    BOOST_REQUIRE(chainstate.InvalidateBlock(state, parent));
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(BlockHeld());
    BOOST_CHECK(fs::exists(HeldPath()));
    // The pool finds a block in place of the parent.
    const Work other = NewWork();
    Submit(other, NonceWhere(other, [](const BlockHash &, bool block) {
                      return block;
                  }).first);
    BOOST_REQUIRE_EQUAL(BlocksFound(), 1U);
    BOOST_REQUIRE(Tip()->nHeight == parent->nHeight);
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(BlockHeld());
    BOOST_CHECK(fs::exists(HeldPath()));
    BOOST_REQUIRE(chainstate.InvalidateBlock(
        state, WITH_LOCK(cs_main, return m_node.chainman->ActiveTip())));
    WITH_LOCK(cs_main, chainstate.ResetBlockFailureFlags(parent));
    BOOST_REQUIRE(chainstate.ActivateBestChain(state));
    const std::string saved = [&] {
        std::ifstream file{HeldPath(), std::ios::binary};
        return std::string{std::istreambuf_iterator<char>{file}, {}};
    }();

    pool->SyncUnpaid(*m_node.chainman);
    const auto before = pool->GetUnpaid();
    CreateAndProcessBlock({}, CScript() << OP_TRUE);
    BOOST_REQUIRE(Tip()->pprev == parent);
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(!BlockHeld());
    BOOST_CHECK(!fs::exists(HeldPath()));
    BOOST_CHECK(Tip()->GetBlockHash() != hash);
    BOOST_CHECK(Same(pool->GetUnpaid(), before));

    // A damaged file is ignored and the pool starts.
    std::string flipped = saved;
    flipped[saved.size() / 2] ^= 1;
    for (const std::string &damaged :
         {std::string{}, saved.substr(0, saved.size() / 2),
          saved.substr(0, saved.size() - 1), flipped}) {
        std::ofstream{HeldPath(), std::ios::binary} << damaged;
        ASSERT_DEBUG_LOG("Ignoring the pool's file of a held block");
        Restart();
        BOOST_CHECK(pool->IsEnabled());
        BOOST_CHECK(!BlockHeld());
        BOOST_CHECK(Same(pool->GetUnpaid(), before));
    }
}

// While the node cannot store the block, because its disk is full say, the pool
// keeps the block and its file, and submits it again once there is room.
struct HeldBlockStorageSetup : HeldBlockCrashSetup {
    fs::path broken, aside;

    HeldBlockStorageSetup() {
        // The node would stop, and may live a while longer.
        m_node.notifications->m_shutdown_on_fatal_error = false;
    }

    //! Nothing can be written to this file of the chain any more.
    void BreakFile(const char *name) {
        WITH_LOCK(cs_main, return std::ref(m_node.chainman->ActiveChainstate()))
            .get()
            .ForceFlushStateToDisk();
        broken = m_args.GetBlocksDirPath() / fs::u8path(name);
        aside = broken + ".aside";
        fs::rename(broken, aside);
        fs::create_directory(broken);
    }
    void MendFile() {
        fs::remove(broken);
        fs::rename(aside, broken);
    }

    void CheckKept() {
        BOOST_REQUIRE(Tip()->GetBlockHash() != hash);
        BOOST_CHECK(BlockHeld());
        BOOST_REQUIRE(fs::exists(HeldPath()));
        BOOST_CHECK_EQUAL(BlocksFound(), 0U);
    }

    void FailThenSubmit(const char *file, bool restart) {
        HoldAndRestart();
        const auto before = pool->GetUnpaid();
        BreakFile(file);
        for (int64_t after = allowed_after; after < allowed_after + 3;
             ++after) {
            SetMockTime(tip_received + after);
            pool->ReleaseHeldBlock(m_node);
            CheckKept();
        }
        MendFile();
        if (restart) Restart();
        SetMockTime(tip_received + allowed_after + 3);
        pool->ReleaseHeldBlock(m_node);
        BOOST_CHECK_EQUAL(BlocksFound(), 1U);
        CheckPaidOnce(before);
    }
};
BOOST_FIXTURE_TEST_CASE(held_block_is_kept_while_the_disk_is_full,
                        HeldBlockStorageSetup) {
    FailThenSubmit("blk00000.dat", /*restart=*/false);
}
BOOST_FIXTURE_TEST_CASE(held_block_is_kept_over_a_restart_with_a_full_disk,
                        HeldBlockStorageSetup) {
    FailThenSubmit("blk00000.dat", /*restart=*/true);
}
// The block itself is stored, and cannot be connected.
BOOST_FIXTURE_TEST_CASE(held_block_is_kept_while_undo_data_cannot_be_written,
                        HeldBlockStorageSetup) {
    FailThenSubmit("rev00000.dat", /*restart=*/false);
}

// A block that did not have to wait has no file until storing it fails.
BOOST_FIXTURE_TEST_CASE(held_block_allowed_at_once_is_kept_too,
                        HeldBlockStorageSetup) {
    const uint64_t nonce = FindBlock();
    const auto unshared = pool->GetUnpaid();
    SetMockTime(tip_received + allowed_after);
    BreakFile("blk00000.dat");
    BOOST_CHECK(!Submit(*work, nonce).block_found);
    CheckKept();
    const auto before = pool->GetUnpaid();
    BOOST_CHECK_GT(before.unpaid.weight, unshared.unpaid.weight);
    MendFile();
    Restart();
    BOOST_CHECK(BlockHeld());
    pool->ReleaseHeldBlock(m_node);
    CheckPaidOnce(before);
}

// A block that the node marked invalid is given up, with its file and record.
BOOST_FIXTURE_TEST_CASE(held_block_that_is_invalid_is_dropped,
                        HeldBlockCrashSetup) {
    HoldAndRestart();
    const auto before = pool->GetUnpaid();
    const auto held = lotus::v2::node::ReadPoolHeldBlock(
        HeldPath(), config.GetChainParams().DiskMagic());
    BOOST_REQUIRE(held);
    SetMockTime(tip_received + allowed_after);
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders(
        {held->block->GetBlockHeader()}, /*min_pow_checked=*/true, state));
    {
        LOCK(cs_main);
        CBlockIndex *index = m_node.chainman->m_blockman.LookupBlockIndex(hash);
        BOOST_REQUIRE(index);
        index->nStatus = index->nStatus.withFailed();
    }
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(!BlockHeld());
    BOOST_CHECK(fs::is_empty(held_dir));
    BOOST_CHECK(Same(pool->GetUnpaid(), before));
}

// The node refuses the block before it has it in its block index.
struct HeldBlockRefusedSetup : HeldBlockCrashSetup {
    //! How often the node checked the block.
    struct Checked final : CValidationInterface {
        BlockHash hash;
        int times{0};
        void BlockChecked(const CBlock &block,
                          const BlockValidationState &) override {
            if (block.GetHash() == hash) ++times;
        }
    };
    std::shared_ptr<Checked> checked = std::make_shared<Checked>();
    int kept_logs{0};
    std::list<std::function<void(const std::string &)>>::iterator log_counter;

    HeldBlockRefusedSetup() {
        m_node.validation_signals->RegisterSharedValidationInterface(checked);
        log_counter = LogInstance().PushBackCallback(
            [this](const std::string &line) {
                if (line.find("could not submit") != std::string::npos) {
                    ++kept_logs;
                }
            });
    }
    ~HeldBlockRefusedSetup() {
        LogInstance().DeleteCallback(log_counter);
        m_node.validation_signals->UnregisterSharedValidationInterface(checked);
    }

    //! Hold a block with this time in its header, which the target allows
    //! from `now` on.
    void HoldWithTime(int64_t block_time, int64_t now) {
        HoldAndRestart();
        auto held = lotus::v2::node::ReadPoolHeldBlock(
            HeldPath(), config.GetChainParams().DiskMagic());
        BOOST_REQUIRE(held);
        fs::remove(HeldPath());
        CBlock block{*held->block};
        block.fChecked = false;
        block.SetBlockTime(block_time);
        do {
            ++block.nNonce;
            hash = block.GetHash();
        } while (!CheckProofOfWork(hash, block.nBits, params) ||
                 !PolicyAllows(hash, block_time, now));
        held->block = std::make_shared<CBlock>(block);
        held->release_time = now;
        BOOST_REQUIRE(lotus::v2::node::WritePoolHeldBlock(
            HeldPath(), config.GetChainParams().DiskMagic(), *held));
        checked->hash = hash;
        Restart();
        BOOST_REQUIRE(BlockHeld());
        SetMockTime(now);
    }

    bool InIndex() {
        LOCK(cs_main);
        return m_node.chainman->m_blockman.LookupBlockIndex(hash);
    }
};

// No header with such a time is ever valid on this parent.
BOOST_FIXTURE_TEST_CASE(held_block_with_an_invalid_header_is_dropped,
                        HeldBlockRefusedSetup) {
    const int64_t too_old =
        WITH_LOCK(cs_main, return Tip()->GetMedianTimePast());
    HoldWithTime(too_old, tip_received + 60);
    const auto before = pool->GetUnpaid();
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(!InIndex());
    BOOST_CHECK_EQUAL(checked->times, 1);
    BOOST_CHECK(!BlockHeld());
    BOOST_CHECK(fs::is_empty(held_dir));
    BOOST_CHECK(Same(pool->GetUnpaid(), before));
}

// The node's clock is behind, and the block is too new until it has caught up.
// The pool asks again after 1, 2, 4, 8, 16 and 16 seconds, and logs it once.
BOOST_FIXTURE_TEST_CASE(held_block_refused_for_now_is_kept,
                        HeldBlockRefusedSetup) {
    const int64_t now = tip_received + 60;
    HoldWithTime(now + MAX_FUTURE_BLOCK_TIME + 40, now);
    const auto before = pool->GetUnpaid();
    for (int64_t second = 0; second < 40; ++second) {
        SetMockTime(now + second);
        pool->ReleaseHeldBlock(m_node);
        BOOST_REQUIRE(BlockHeld());
        BOOST_REQUIRE(fs::exists(HeldPath()));
    }
    BOOST_CHECK(!InIndex());
    BOOST_CHECK_EQUAL(checked->times, 6);
    BOOST_CHECK_EQUAL(kept_logs, 1);
    SetMockTime(now + 47);
    pool->ReleaseHeldBlock(m_node);
    CheckPaidOnce(before);
}

// Whatever is in the way of the files, the pool starts, restores what it can
// and holds blocks.
BOOST_FIXTURE_TEST_CASE(held_block_directory_with_other_things_in_it,
                        HeldBlockCrashSetup) {
    const uint64_t nonce = FindBlock();
    Submit(*work, nonce);
    BOOST_REQUIRE(fs::exists(HeldPath()));
    for (const char *name : {"a", "z", "a.dat", "z.dat"}) {
        fs::create_directories(held_dir / fs::u8path(name) / "inner");
    }
    {
        ASSERT_DEBUG_LOG("Cannot delete");
        Restart();
    }
    BOOST_CHECK(pool->IsEnabled());
    BOOST_CHECK(BlockHeld());
    BOOST_CHECK(fs::exists(held_dir / "a" / "inner"));
    SetMockTime(tip_received + allowed_after);
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(Tip()->GetBlockHash() == hash);
}
BOOST_FIXTURE_TEST_CASE(held_block_directory_that_is_a_file,
                        HeldBlockCrashSetup) {
    fs::remove_all(held_dir);
    std::ofstream{held_dir} << "x";
    {
        ASSERT_DEBUG_LOG("Cannot read the pool's held blocks");
        Restart();
    }
    BOOST_CHECK(pool->IsEnabled());
    const uint64_t nonce = FindBlock();
    Submit(*work, nonce);
    BOOST_CHECK(BlockHeld());
    SetMockTime(tip_received + allowed_after);
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(Tip()->GetBlockHash() == hash);
    BOOST_CHECK_EQUAL(BlocksFound(), 1U);
}

// Of the blocks found too soon on a tip the pool keeps the one with the
// lowest hash, whichever came first: it is the first the target reaches.
// Any share submitted when it does releases it.
BOOST_FIXTURE_TEST_CASE(rtt_lowest_hash_is_held_and_a_share_releases_it,
                        MiningPoolRttSetup) {
    SetMockTime(tip_received + 5);
    const CBlockIndex *parent = Tip();
    const Work late = NewWork(), early = NewWork(), middle = NewWork(),
               other = NewWork();
    const auto block_allowed = [&](const Work &work, int64_t from,
                                   int64_t until) {
        return NonceWhere(work, [&, from, until](const BlockHash &h,
                                                 bool block) {
            if (!block) {
                return false;
            }
            const int64_t after = AllowedAfter(h, work.block_time);
            return from <= after && after <= until;
        });
    };
    const auto [late_nonce, late_hash] = block_allowed(late, 21, 23);
    const auto [early_nonce, early_hash] = block_allowed(early, 10, 14);
    const auto [middle_nonce, middle_hash] = block_allowed(middle, 16, 19);
    const int64_t early_after = AllowedAfter(early_hash, early.block_time);

    for (const auto &[work, nonce] :
         {std::pair{&late, late_nonce}, std::pair{&early, early_nonce},
          std::pair{&middle, middle_nonce}}) {
        BOOST_CHECK(!Submit(*work, nonce).block_found);
        BOOST_CHECK(BlockHeld());
        BOOST_CHECK(Tip() == parent);
    }

    // Shares that are not blocks, one a second.
    CBlockHeader header = other.job.header_134;
    uint64_t local = 0;
    const auto plain_share = [&] {
        pool->SetWorkerShareTarget(other.address, other.worker.share_target,
                                   config);
        while (true) {
            header.nNonce = (uint64_t(other.worker.nonce_prefix) << 40) |
                            ++local;
            const BlockHash hash = header.GetHash();
            if (HashMeetsTarget(hash, other.worker.share_target) &&
                !HashMeetsTarget(hash, other.job.network_target)) {
                return Submit(other, header.nNonce);
            }
        }
    };
    for (int64_t after = 6; after < early_after; ++after) {
        SetMockTime(tip_received + after);
        BOOST_REQUIRE(!plain_share().block_found);
        BOOST_REQUIRE(Tip() == parent);
        BOOST_REQUIRE(BlockHeld());
    }
    SetMockTime(tip_received + early_after);
    // The share that releases the block is not the block.
    BOOST_CHECK(!plain_share().block_found);
    BOOST_REQUIRE(Tip()->GetBlockHash() == early_hash);
    BOOST_CHECK(Tip()->pprev == parent);
    BOOST_CHECK_EQUAL(BlocksFound(), 1U);
    BOOST_CHECK_EQUAL(pool->GetWorkerStatsJSON(early.address)
                          .find_value("worker_blocks_found")
                          .getInt<uint64_t>(),
                      1U);
    // The others were never submitted: the pool knows one block.
    BOOST_CHECK(!BlockHeld());
    const auto unpaid = pool->GetUnpaid();
    BOOST_CHECK_EQUAL(unpaid.applied.size(), 1U);
    BOOST_CHECK(unpaid.pending.empty());
    SetMockTime(tip_received + 60);
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(Tip()->GetBlockHash() == early_hash);
    LOCK(cs_main);
    BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(late_hash));
    BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(middle_hash));
}

// A held block is dropped when another block becomes the tip. Its shares
// stay unpaid work, and the pool's next block pays for them.
BOOST_FIXTURE_TEST_CASE(rtt_held_block_is_dropped_when_the_tip_changes,
                        MiningPoolRttSetup) {
    SetMockTime(tip_received + 10);
    const Work work = NewWork();
    const auto [nonce, hash] =
        NonceWhere(work, [&](const BlockHash &h, bool block) {
            return block &&
                   !PolicyAllows(h, work.block_time, tip_received + 15);
        });
    BOOST_CHECK(!Submit(work, nonce).block_found);
    BOOST_CHECK(BlockHeld());
    const auto held = pool->GetUnpaid();
    BOOST_CHECK_GT(held.unpaid.weight, 0U);

    // Somebody else's block.
    const CBlock theirs = CreateAndProcessBlock({}, CScript() << OP_TRUE);
    BOOST_REQUIRE(Tip()->GetBlockHash() == theirs.GetHash());
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(!BlockHeld());
    // Long after the target would have allowed it, it is still gone.
    SetMockTime(tip_received + 200);
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(Tip()->GetBlockHash() == theirs.GetHash());
    BOOST_CHECK(
        WITH_LOCK(cs_main,
                  return !m_node.chainman->m_blockman.LookupBlockIndex(hash)));
    BOOST_CHECK_EQUAL(BlocksFound(), 0U);
    // Nothing was taken from the unpaid work and no block was recorded.
    BOOST_CHECK(Same(pool->GetUnpaid(), held));
    BOOST_CHECK(held.pending.empty() && held.applied.empty());

    // The pool's next block pays for the dropped block's share.
    const Work next = NewWork();
    BOOST_REQUIRE(!next.job.work.empty());
    BOOST_CHECK(std::any_of(next.job.work.begin(), next.job.work.end(),
                            [&](const lotus::v2::node::PoolWork &item) {
                                return item.payee == AddressRoot(work.address);
                            }));
    const auto [next_nonce, next_hash] = NonceWhere(
        next, [&](const BlockHash &h, bool block) { return block; });
    BOOST_CHECK(PolicyAllows(next_hash, next.block_time, GetTime()));
    BOOST_CHECK(Submit(next, next_nonce).block_found);
    const auto paid = pool->GetUnpaid();
    BOOST_REQUIRE_EQUAL(paid.applied.size(), 1U);
    BOOST_CHECK(paid.applied[0].hash == next_hash);
    BOOST_CHECK(std::any_of(paid.applied[0].taken.begin(),
                            paid.applied[0].taken.end(),
                            [&](const lotus::v2::node::PoolWork &item) {
                                return item.payee == AddressRoot(work.address);
                            }));
}

// The pool has found a block when the active chain has it. A block the node
// parks is not found, and takes no unpaid work, unless the chain comes to
// have it; its record is the pending one that follows the chain.
BOOST_FIXTURE_TEST_CASE(rtt_parked_block_is_not_a_found_block,
                        MiningPoolRttSetup) {
    SetMockTime(tip_received + 10);
    const CBlockIndex *parent = Tip();
    const Work work = NewWork();
    const auto [nonce, hash] =
        NonceWhere(work, [&](const BlockHash &h, bool block) {
            return block &&
                   !PolicyAllows(h, work.block_time, tip_received + 15);
        });
    BOOST_CHECK(!Submit(work, nonce).block_found);
    const auto held = pool->GetUnpaid();

    // The node has the block's header already, and has parked it: the pool
    // is about to submit a block its node will not connect.
    CBlockHeader header = work.job.header_134;
    header.nNonce = nonce;
    BOOST_REQUIRE(header.GetHash() == hash);
    BlockValidationState state;
    const CBlockIndex *index{nullptr};
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders(
        {header}, /*min_pow_checked=*/true, state, &index));
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ParkBlock(
        state, const_cast<CBlockIndex *>(index)));

    SetMockTime(tip_received + 30);
    pool->ReleaseHeldBlock(m_node);
    BOOST_CHECK(!BlockHeld());
    BOOST_CHECK(Tip() == parent);
    {
        LOCK(cs_main);
        BOOST_CHECK(index->nStatus.isParked());
        BOOST_CHECK(!index->nStatus.isInvalid());
        BOOST_CHECK(index->nStatus.hasData());
    }
    // Not found, and nothing paid for.
    BOOST_CHECK_EQUAL(BlocksFound(), 0U);
    BOOST_CHECK_EQUAL(pool->GetWorkerStatsJSON(work.address)
                          .find_value("worker_blocks_found")
                          .getInt<uint64_t>(),
                      0U);
    const auto parked = pool->GetUnpaid();
    BOOST_CHECK(parked.unpaid == held.unpaid);
    BOOST_CHECK_EQUAL(parked.round, 0U);
    BOOST_CHECK(parked.applied.empty());
    BOOST_REQUIRE_EQUAL(parked.pending.size(), 1U);
    BOOST_CHECK(parked.pending[0].hash == hash);

    // The chain comes to have it after all (as when Avalanche accepts a
    // parked block): its work is then taken, once.
    {
        LOCK(cs_main);
        m_node.chainman->ActiveChainstate().UnparkBlock(
            const_cast<CBlockIndex *>(index));
    }
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(state));
    BOOST_REQUIRE(Tip() == index);
    pool->SyncUnpaid(*m_node.chainman);
    const auto joined = pool->GetUnpaid();
    BOOST_CHECK(joined.pending.empty());
    BOOST_REQUIRE_EQUAL(joined.applied.size(), 1U);
    BOOST_CHECK(joined.applied[0].hash == hash);
    BOOST_CHECK_EQUAL(joined.round, 1U);
}

// A block the node parked stays among the pool's pending blocks. Sent again
// after a restart on the same tip, it was recorded a second time, and when
// the chain came to have it its work was taken twice.
BOOST_FIXTURE_TEST_CASE(rtt_a_block_sent_again_after_a_restart_is_recorded_once,
                        MiningPoolRttSetup) {
    SetMockTime(tip_received + 10);
    const CBlockIndex *parent = Tip();
    const Work work = NewWork();
    const uint64_t time = work.block_time + 40;
    CBlockHeader header = work.job.header_134;
    header.SetBlockTime(time);
    BlockHash hash;
    for (uint64_t local = 1;; ++local) {
        BOOST_REQUIRE(local < 200000);
        header.nNonce = (uint64_t(work.worker.nonce_prefix) << 40) | local;
        hash = header.GetHash();
        if (HashMeetsTarget(hash, work.job.network_target) &&
            !PolicyAllows(hash, time, tip_received + 15) &&
            PolicyAllows(hash, time, tip_received + 30)) {
            break;
        }
    }
    const uint64_t nonce = header.nNonce;
    BOOST_REQUIRE(pool->SubmitShare(config, m_node, work.job.job_id,
                                    work.address, time, nonce)
                      .accepted);
    BlockValidationState state;
    const CBlockIndex *index{nullptr};
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders(
        {header}, /*min_pow_checked=*/true, state, &index));
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ParkBlock(
        state, const_cast<CBlockIndex *>(index)));
    SetMockTime(tip_received + 30);
    pool->ReleaseHeldBlock(m_node);
    BOOST_REQUIRE(Tip() == parent);
    BOOST_REQUIRE_EQUAL(pool->GetUnpaid().pending.size(), 1U);

    node::StopMiningPool(m_node);
    auto restarted = std::make_shared<node::MiningPoolManager>();
    restarted->Configure(*m_node.args, config,
                         node::PoolUnpaidPath(*m_node.args));
    std::atomic_store(&m_node.mining_pool, restarted);
    PoolJob job;
    PoolWorker worker;
    restarted->GetMiningJobJSON(config, m_node, work.address, &job, &worker);
    BOOST_REQUIRE_EQUAL(worker.nonce_prefix, work.worker.nonce_prefix);
    BOOST_CHECK(restarted
                    ->SubmitShare(config, m_node, job.job_id, work.address,
                                  time, nonce)
                    .share_hash != hash);
    for (int64_t after = 30; after < 60; ++after) {
        SetMockTime(tip_received + after);
        restarted->ReleaseHeldBlock(m_node);
    }
    const auto unpaid = restarted->GetUnpaid();
    size_t records = 0;
    for (const auto *list : {&unpaid.pending, &unpaid.applied}) {
        records += std::count_if(list->begin(), list->end(),
                                 [&](const auto &r) { return r.hash == hash; });
    }
    BOOST_CHECK_EQUAL(records, 1U);
}

namespace {

struct SimpleHTTPResponse {
    int status{0};
    std::map<std::string, std::string> headers;
    std::string body;
};

SimpleHTTPResponse SendHTTPRequest(uint16_t port,
                                   boost::beast::http::verb method,
                                   const std::string &target,
                                   const std::string &body = "",
                                   const std::string &auth_header = "") {
    namespace asio = boost::asio;
    namespace beast = boost::beast;
    namespace http = beast::http;
    using tcp = asio::ip::tcp;

    asio::io_context ioc;
    tcp::socket socket(ioc);
    socket.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));

    http::request<http::string_body> req{method, target, 11};
    req.set(http::field::host, "127.0.0.1");
    req.set(http::field::connection, "close");
    if (!auth_header.empty()) {
        req.set(http::field::authorization, auth_header);
    }
    if (!body.empty()) {
        req.set(http::field::content_type, "application/json");
        req.body() = body;
        req.prepare_payload();
    }

    http::write(socket, req);
    beast::flat_buffer buffer;
    http::response<http::string_body> res;
    http::read(socket, buffer, res);

    SimpleHTTPResponse out;
    out.status = static_cast<int>(res.result_int());
    for (const auto &field : res) {
        out.headers[std::string(field.name_string())] =
            std::string(field.value());
    }
    out.body = std::move(res.body());

    boost::system::error_code ec;
    socket.shutdown(tcp::socket::shutdown_both, ec);
    return out;
}

uint16_t PickFreeLocalPort() {
    boost::asio::io_context ioc;
    boost::asio::ip::tcp::acceptor acceptor(
        ioc, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return acceptor.local_endpoint().port();
}

struct ScopedPoolHTTPServer {
    uint16_t port{0};
    std::any context;
    RPCServer rpc_server;
    std::unique_ptr<HTTPRPCRequestProcessor> processor;
    boost::signals2::connection block_tip_conn;

    ScopedPoolHTTPServer(Config &config, node::NodeContext &node,
                         int max_longpoll = DEFAULT_POOL_MAX_LONGPOLL,
                         int workqueue = DEFAULT_HTTP_WORKQUEUE,
                         int threads = DEFAULT_HTTP_THREADS)
        : port(PickFreeLocalPort()), context(&node) {
#ifndef WIN32
        signal(SIGPIPE, SIG_IGN);
#endif
        gArgs.ForceSetArg("-rpcbind", "127.0.0.1");
        gArgs.ForceSetArg("-rpcport", std::to_string(port));
        gArgs.ForceSetArg("-rpcuser", "pooltest");
        gArgs.ForceSetArg("-rpcpassword", "poolpass");
        gArgs.ForceSetArg("-tls", "0");
        gArgs.ForceSetArg("-rpcworkqueue", std::to_string(workqueue));
        gArgs.ForceSetArg("-rpcthreads", std::to_string(threads));
        gArgs.ForceSetArg("-poolmaxlongpoll", std::to_string(max_longpoll));

        block_tip_conn = uiInterface.NotifyBlockTip_connect(
            std::bind(RPCNotifyBlockChange, std::placeholders::_2));
        StartRPC();
        if (RPCIsInWarmup(nullptr)) {
            SetRPCWarmupFinished();
        }
        {
            LOCK(cs_main);
            RPCNotifyBlockChange(node.chainman->ActiveTip());
        }
        BOOST_REQUIRE(InitHTTPServer(config));
        processor = std::make_unique<HTTPRPCRequestProcessor>(
            config, rpc_server, context);
        BOOST_REQUIRE(StartHTTPRPC(*processor));
        StartHTTPServer();
    }

    ~ScopedPoolHTTPServer() {
        block_tip_conn.disconnect();
        InterruptHTTPRPC();
        InterruptHTTPServer();
        InterruptRPC();
        StopHTTPRPC();
        StopHTTPServer();
        StopRPC();
        gArgs.ClearForcedArg("-rpcbind");
        gArgs.ClearForcedArg("-rpcport");
        gArgs.ClearForcedArg("-rpcuser");
        gArgs.ClearForcedArg("-rpcpassword");
        gArgs.ClearForcedArg("-tls");
        gArgs.ClearForcedArg("-rpcworkqueue");
        gArgs.ClearForcedArg("-rpcthreads");
        gArgs.ClearForcedArg("-poolmaxlongpoll");
    }
};

} // namespace

BOOST_AUTO_TEST_CASE(many_concurrent_workers_keep_their_jobs_and_share_template_txs) {
    static_assert(DEFAULT_POOL_MAX_LONGPOLL == 4096);

    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);

    constexpr size_t kNumWorkers = 120;
    std::vector<lotus::v2::node::PoolJob> jobs(kNumWorkers);
    std::vector<lotus::v2::node::PoolWorker> workers(kNumWorkers);

    // Fetch jobs concurrently for 120 distinct workers on the same tip.
    std::atomic<bool> go{false};
    std::atomic<int> errors{0};
    std::vector<std::thread> fetch_threads;
    fetch_threads.reserve(kNumWorkers);
    for (size_t i = 0; i < kNumWorkers; ++i) {
        fetch_threads.emplace_back([&, i] {
            while (!go.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            try {
                const std::string wid = "worker_" + std::to_string(i);
                pool->GetMiningJobJSON(config, m_node, wid, &jobs[i],
                                       &workers[i]);
            } catch (...) {
                ++errors;
            }
        });
    }
    go.store(true, std::memory_order_release);
    for (auto &t : fetch_threads) {
        t.join();
    }
    BOOST_REQUIRE_EQUAL(errors.load(), 0);

    // Every job on the same template must share the exact same immutable
    // template_txs vector pointer instead of cloning block transactions.
    BOOST_REQUIRE(jobs[0].template_txs != nullptr);
    const auto *shared_ptr_addr = jobs[0].template_txs.get();
    for (size_t i = 0; i < kNumWorkers; ++i) {
        BOOST_CHECK_GT(jobs[i].job_id, 0U);
        BOOST_CHECK_EQUAL(jobs[i].template_txs.get(), shared_ptr_addr);
    }

    // All 120 workers submit valid shares concurrently; no job is forgotten.
    std::vector<uint64_t> share_nonces(kNumWorkers);
    for (size_t i = 0; i < kNumWorkers; ++i) {
        share_nonces[i] = FindShareNonce(
            jobs[i].header_134, workers[i].nonce_prefix,
            jobs[i].share_target, jobs[i].network_target,
            /*require_above_network_target=*/true, 1);
    }

    std::atomic<size_t> accepted{0};
    std::atomic<size_t> evicted{0};
    go.store(false, std::memory_order_relaxed);
    std::vector<std::thread> submit_threads;
    submit_threads.reserve(kNumWorkers);
    for (size_t i = 0; i < kNumWorkers; ++i) {
        submit_threads.emplace_back([&, i] {
            while (!go.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            const std::string wid = "worker_" + std::to_string(i);
            const auto res = pool->SubmitShare(config, m_node, jobs[i].job_id,
                                               wid, std::nullopt,
                                               share_nonces[i]);
            if (res.accepted) {
                ++accepted;
            } else if (res.reason == "job-not-found") {
                ++evicted;
            }
        });
    }
    go.store(true, std::memory_order_release);
    for (auto &t : submit_threads) {
        t.join();
    }
    BOOST_CHECK_EQUAL(evicted.load(), 0U);
    BOOST_CHECK_EQUAL(accepted.load(), kNumWorkers);
}

BOOST_AUTO_TEST_CASE(http_longpoll_since_tip_mismatch_malformed_and_block_reorg_wakeup) {
    GlobalConfig config;
    auto pool = node::GetMiningPool(m_node);

    ScopedPoolHTTPServer server(config, m_node);

    BlockHash tip0;
    {
        LOCK(cs_main);
        tip0 = m_node.chainman->ActiveTip()->GetBlockHash();
    }

    // (a) since_tip mismatch returns immediately (<100ms) even with timeout_ms=15000.
    const std::string mismatched_tip(64, 'a');
    BOOST_REQUIRE(mismatched_tip != tip0.GetHex());
    {
        const auto start = std::chrono::steady_clock::now();
        const auto res = SendHTTPRequest(
            server.port, boost::beast::http::verb::get,
            "/pool/jobs?worker=lp_mismatch&longpoll=1&since_tip=" +
                mismatched_tip + "&timeout_ms=15000");
        const auto elapsed_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start)
                .count();
        BOOST_CHECK_EQUAL(res.status, HTTP_OK);
        BOOST_CHECK_LT(elapsed_ms, 3000);
        UniValue body;
        BOOST_REQUIRE(body.read(res.body));
        BOOST_CHECK_EQUAL(body.find_value("prev_block_hash").get_str(),
                          tip0.GetHex());
    }

    // Malformed since_tip values fail safe with immediate non-longpoll return.
    for (const std::string &bad :
         {std::string(""), std::string("not-hex"), std::string("1234"),
          "0x" + tip0.GetHex(), tip0.GetHex() + "00"}) {
        const auto start = std::chrono::steady_clock::now();
        const auto res = SendHTTPRequest(
            server.port, boost::beast::http::verb::get,
            "/pool/jobs?worker=lp_bad&longpoll=1&since_tip=" + bad +
                "&timeout_ms=15000");
        const auto elapsed_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start)
                .count();
        BOOST_CHECK_EQUAL(res.status, HTTP_OK);
        BOOST_CHECK_LT(elapsed_ms, 3000);
        UniValue body;
        BOOST_REQUIRE(body.read(res.body));
        BOOST_CHECK_EQUAL(body.find_value("prev_block_hash").get_str(),
                          tip0.GetHex());
    }

    // Non-matching path suffix still returns 404.
    {
        const auto res = SendHTTPRequest(
            server.port, boost::beast::http::verb::get, "/pool/jobs_extra");
        BOOST_CHECK_EQUAL(res.status, HTTP_NOT_FOUND);
    }

    // (b) longpoll=1&since_tip=<current> wakes quickly (<250ms) when a new block arrives.
    auto wait_for_waiters = [](size_t expected) {
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (HTTPActivePoolLongPollCount() < expected &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        BOOST_REQUIRE_GE(HTTPActivePoolLongPollCount(), expected);
    };

    {
        auto fut = std::async(std::launch::async, [&] {
            return SendHTTPRequest(
                server.port, boost::beast::http::verb::get,
                "/pool/jobs?worker=lp_block&longpoll=1&since_tip=" +
                    tip0.GetHex() + "&timeout_ms=15000");
        });
        wait_for_waiters(1);

        const auto wake_start = std::chrono::steady_clock::now();
        mineBlocks(1);
        BlockHash tip1;
        {
            LOCK(cs_main);
            tip1 = m_node.chainman->ActiveTip()->GetBlockHash();
        }
        BOOST_REQUIRE(tip1 != tip0);

        BOOST_REQUIRE(fut.wait_for(std::chrono::seconds(5)) ==
                      std::future_status::ready);
        const auto wake_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - wake_start)
                .count();
        const auto res = fut.get();
        BOOST_CHECK_EQUAL(res.status, HTTP_OK);
        BOOST_CHECK_LT(wake_ms, 5000);
        UniValue body;
        BOOST_REQUIRE(body.read(res.body));
        BOOST_CHECK_EQUAL(body.find_value("prev_block_hash").get_str(),
                          tip1.GetHex());
        BOOST_CHECK_EQUAL(body.find_value("height").getInt<int>(), 102);

        // Also confirm RPCNotifyBlockChange wakes long-pollers on reorg/unwind (InvalidateBlock).
        auto reorg_fut = std::async(std::launch::async, [&] {
            return SendHTTPRequest(
                server.port, boost::beast::http::verb::get,
                "/pool/jobs?worker=lp_reorg&longpoll=1&since_tip=" +
                    tip1.GetHex() + "&timeout_ms=15000");
        });
        wait_for_waiters(1);

        CBlockIndex *pindex_tip1 = nullptr;
        {
            LOCK(cs_main);
            pindex_tip1 = m_node.chainman->m_blockman.LookupBlockIndex(tip1);
        }
        BOOST_REQUIRE(pindex_tip1 != nullptr);

        BlockValidationState state;
        const auto reorg_start = std::chrono::steady_clock::now();
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(
            state, pindex_tip1));
        BOOST_REQUIRE(reorg_fut.wait_for(std::chrono::seconds(5)) ==
                      std::future_status::ready);
        const auto reorg_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - reorg_start)
                .count();
        const auto reorg_res = reorg_fut.get();
        BOOST_CHECK_EQUAL(reorg_res.status, HTTP_OK);
        BOOST_CHECK_LT(reorg_ms, 5000);
        UniValue reorg_body;
        BOOST_REQUIRE(reorg_body.read(reorg_res.body));
        BOOST_CHECK_EQUAL(reorg_body.find_value("prev_block_hash").get_str(),
                          tip0.GetHex());
        BOOST_CHECK_EQUAL(reorg_body.find_value("height").getInt<int>(), 101);
    }
}

BOOST_AUTO_TEST_CASE(http_longpoll_30_waiters_no_starvation_and_poolmaxlongpoll_cap) {
    GlobalConfig config;
    auto pool = node::GetMiningPool(m_node);

    // (c) 30 long-pollers that arrive at the same moment, many more than
    // DEFAULT_HTTP_THREADS, are all taken, and MUST NOT starve /pool/submit, /pool/stats, or JSON-RPC getblockcount.
    {
        ScopedPoolHTTPServer server(config, m_node, DEFAULT_POOL_MAX_LONGPOLL,
                                    DEFAULT_HTTP_WORKQUEUE,
                                    DEFAULT_HTTP_THREADS);

        BlockHash tip0;
        {
            LOCK(cs_main);
            tip0 = m_node.chainman->ActiveTip()->GetBlockHash();
        }

        // Pre-fetch a job and find a valid share to submit while 30 long-pollers sleep.
        lotus::v2::node::PoolJob cached_job;
        lotus::v2::node::PoolWorker cached_worker;
        pool->GetMiningJobJSON(config, m_node, "submit_worker", &cached_job,
                               &cached_worker);
        const uint64_t valid_nonce = FindShareNonce(
            cached_job.header_134, cached_worker.nonce_prefix,
            cached_job.share_target, cached_job.network_target,
            /*require_above_network_target=*/true, 1);

        constexpr size_t kConcurrentLongPollers = 30;
        std::vector<std::future<SimpleHTTPResponse>> waiters;
        waiters.reserve(kConcurrentLongPollers);
        for (size_t i = 0; i < kConcurrentLongPollers; ++i) {
            waiters.push_back(std::async(std::launch::async, [&, i] {
                return SendHTTPRequest(
                    server.port, boost::beast::http::verb::get,
                    "/pool/jobs?worker=lp_" + std::to_string(i) +
                        "&longpoll=1&since_tip=" + tip0.GetHex() +
                        "&timeout_ms=15000");
            }));
        }

        const auto wait_deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (HTTPActivePoolLongPollCount() < kConcurrentLongPollers &&
               std::chrono::steady_clock::now() < wait_deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        BOOST_REQUIRE_EQUAL(HTTPActivePoolLongPollCount(),
                            kConcurrentLongPollers);

        // 1. /pool/stats responds immediately with 200.
        const auto stats_res = SendHTTPRequest(
            server.port, boost::beast::http::verb::get,
            "/pool/stats?worker=submit_worker");
        BOOST_CHECK_EQUAL(stats_res.status, HTTP_OK);

        // 2. /pool/submit responds immediately with 200 and accepts the share.
        UniValue submit_body(UniValue::VOBJ);
        submit_body.pushKV("job_id", std::to_string(cached_job.job_id));
        submit_body.pushKV("worker", "submit_worker");
        submit_body.pushKV("nonce", std::to_string(valid_nonce));
        const auto submit_res = SendHTTPRequest(
            server.port, boost::beast::http::verb::post, "/pool/submit",
            submit_body.write());
        BOOST_CHECK_EQUAL(submit_res.status, HTTP_OK);
        UniValue submit_json;
        BOOST_REQUIRE(submit_json.read(submit_res.body));
        BOOST_CHECK_EQUAL(submit_json.find_value("accepted").get_bool(), true);

        // 3. JSON-RPC getblockcount responds immediately with 200.
        const std::string basic_auth =
            "Basic " + EncodeBase64(std::string("pooltest:poolpass"));
        const auto rpc_res = SendHTTPRequest(
            server.port, boost::beast::http::verb::post, "/",
            R"({"jsonrpc":"1.0","id":"1","method":"getblockcount","params":[]})",
            basic_auth);
        BOOST_CHECK_EQUAL(rpc_res.status, HTTP_OK);
        UniValue rpc_json;
        BOOST_REQUIRE(rpc_json.read(rpc_res.body));
        BOOST_CHECK_EQUAL(rpc_json.find_value("result").getInt<int>(), 100);

        // Mine a block and confirm all 30 long-pollers wake promptly with the new tip.
        mineBlocks(1);
        BlockHash tip1;
        {
            LOCK(cs_main);
            tip1 = m_node.chainman->ActiveTip()->GetBlockHash();
        }
        for (auto &f : waiters) {
            BOOST_REQUIRE(f.wait_for(std::chrono::seconds(2)) ==
                          std::future_status::ready);
            const auto res = f.get();
            BOOST_CHECK_EQUAL(res.status, HTTP_OK);
            UniValue body;
            BOOST_REQUIRE(body.read(res.body));
            BOOST_CHECK_EQUAL(body.find_value("prev_block_hash").get_str(),
                              tip1.GetHex());
        }
        BOOST_CHECK_EQUAL(HTTPActivePoolLongPollCount(), 0U);
    }

    // (c2) -poolmaxlongpoll cap: when full, extra long-poll requests skip
    // waiting and return 200 immediately with X-Pool-Longpoll: busy (not 503).
    {
        ScopedPoolHTTPServer server(config, m_node, /*max_longpoll=*/2);

        BlockHash tip;
        {
            LOCK(cs_main);
            tip = m_node.chainman->ActiveTip()->GetBlockHash();
        }

        std::vector<std::future<SimpleHTTPResponse>> waiters;
        for (int i = 0; i < 2; ++i) {
            waiters.push_back(std::async(std::launch::async, [&, i] {
                return SendHTTPRequest(
                    server.port, boost::beast::http::verb::get,
                    "/pool/jobs?worker=cap_" + std::to_string(i) +
                        "&longpoll=1&since_tip=" + tip.GetHex() +
                        "&timeout_ms=15000");
            }));
        }

        const auto wait_deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (HTTPActivePoolLongPollCount() < 2 &&
               std::chrono::steady_clock::now() < wait_deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        BOOST_REQUIRE_EQUAL(HTTPActivePoolLongPollCount(), 2U);

        const auto start = std::chrono::steady_clock::now();
        const auto overflow_res = SendHTTPRequest(
            server.port, boost::beast::http::verb::get,
            "/pool/jobs?worker=cap_overflow&longpoll=1&since_tip=" +
                tip.GetHex() + "&timeout_ms=15000");
        const auto elapsed_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start)
                .count();
        BOOST_CHECK_EQUAL(overflow_res.status, HTTP_OK);
        BOOST_CHECK_LT(elapsed_ms, 3000);
        auto busy_hdr = overflow_res.headers.find("X-Pool-Longpoll");
        BOOST_REQUIRE(busy_hdr != overflow_res.headers.end());
        BOOST_CHECK_EQUAL(busy_hdr->second, "busy");
        UniValue body;
        BOOST_REQUIRE(body.read(overflow_res.body));
        BOOST_CHECK_EQUAL(body.find_value("prev_block_hash").get_str(),
                          tip.GetHex());

        // Wake the 2 waiters cleanly via a new block.
        mineBlocks(1);
        for (auto &f : waiters) {
            BOOST_REQUIRE(f.wait_for(std::chrono::seconds(2)) ==
                          std::future_status::ready);
            BOOST_CHECK_EQUAL(f.get().status, HTTP_OK);
        }
        BOOST_CHECK_EQUAL(HTTPActivePoolLongPollCount(), 0U);
    }
}

BOOST_AUTO_TEST_SUITE_END()

// The one rule for what a pool block pays: each recipient for an eighth of
// its unpaid work, those with the most when they do not all fit.
namespace {

using lotus::v2::node::AddPoolShare;
using lotus::v2::node::ComputePoolSettlement;
using lotus::v2::node::PoolBlockRecord;
using lotus::v2::node::PoolPayee;
using lotus::v2::node::PoolPayment;
using lotus::v2::node::PoolSettlement;
using lotus::v2::node::PoolUnpaid;
using lotus::v2::node::PoolUnpaidState;
using lotus::v2::node::PoolWork;
using lotus::v2::node::PoolWorkerOutputCapacity;
using lotus::v2::node::ReadPoolUnpaid;
using lotus::v2::node::ReconcilePoolUnpaid;
using lotus::v2::node::RestorePoolWork;
using lotus::v2::node::TakePoolWork;
using lotus::v2::node::WritePoolUnpaid;

/** Payees order as their numbers do. */
PoolPayee Payee(uint32_t number) {
    PoolPayee payee{};
    payee[0] = uint8_t(number >> 16);
    payee[1] = uint8_t(number >> 8);
    payee[2] = uint8_t(number);
    return payee;
}

uint32_t Number(const PoolPayee &payee) {
    return uint32_t(payee[0]) << 16 | uint32_t(payee[1]) << 8 | payee[2];
}

Amount Atoms(int64_t atoms) {
    return atoms * SATOSHI;
}

PoolUnpaid Unpaid(const std::vector<PoolWork> &work) {
    PoolUnpaid unpaid;
    RestorePoolWork(unpaid, work);
    return unpaid;
}

/** Whether a settlement satisfies what every settlement does. */
bool SettlementHolds(const PoolUnpaid &unpaid, const PoolSettlement &s,
                     int64_t reward, size_t max_outputs, int64_t dust) {
    if (s.payments.empty() != s.paid.empty() ||
        s.payments.size() > max_outputs) {
        return false;
    }
    // Paid in full, in outputs that can be spent, to those whose work is
    // taken.
    Amount sum = Amount::zero();
    std::set<PoolPayee> payees;
    for (const PoolPayment &payment : s.payments) {
        if (payment.amount < Atoms(dust) || !payees.insert(payment.payee).second) {
            return false;
        }
        sum += payment.amount;
    }
    if (!s.payments.empty() && sum != Atoms(reward)) {
        return false;
    }
    std::set<PoolPayee> worked;
    for (const PoolWork &work : s.paid) {
        worked.insert(work.payee);
    }
    if (worked != payees) {
        return false;
    }
    // The work is there to take, and no work is both paid and dropped.
    PoolUnpaid scratch = unpaid;
    return TakePoolWork(scratch, s.paid) == s.paid &&
           TakePoolWork(scratch, s.dropped) == s.dropped;
}

PoolSettlement Settle(const PoolUnpaid &unpaid, uint32_t round, int64_t reward,
                      size_t max_outputs, int64_t dust) {
    const PoolSettlement s = ComputePoolSettlement(
        unpaid, round, Atoms(reward), max_outputs, Atoms(dust));
    const PoolSettlement again = ComputePoolSettlement(
        unpaid, round, Atoms(reward), max_outputs, Atoms(dust));
    BOOST_CHECK(s.payments == again.payments && s.paid == again.paid &&
                s.dropped == again.dropped);
    BOOST_CHECK(SettlementHolds(unpaid, s, reward, max_outputs, dust));
    return s;
}

std::vector<PoolPayment> Payments(std::initializer_list<std::pair<uint32_t, int64_t>> list) {
    std::vector<PoolPayment> payments;
    for (const auto &[number, atoms] : list) {
        payments.push_back({Payee(number), Atoms(atoms)});
    }
    return payments;
}

//! A worker reward and the dust limit, in atoms, for the simulations.
constexpr int64_t SIM_REWARD = 123'456'789;
constexpr int64_t SIM_DUST = 546;

/** A pool: shares come in, blocks pay. */
struct PoolSim {
    PoolUnpaidState state;
    const PoolUnpaid &unpaid{state.unpaid};
    const uint32_t &round{state.round};
    size_t max_outputs{217};
    //! By payee number: the weight of its shares and the atoms it was paid.
    std::vector<uint64_t> work, pay;
    uint64_t added{0}, paid{0}, dropped{0}, blocks{0};
    //! How many pool blocks a share waited, at most and by weight.
    uint32_t max_wait{0};
    double wait_sum{0};
    //! The unpaid weight when a block is found, at most and summed.
    uint64_t max_backlog{0};
    double backlog_sum{0};
    size_t max_recipients{0};
    bool holds{true};

    explicit PoolSim(size_t payees) : work(payees), pay(payees) {}
    PoolSim(const PoolSim &) = delete;

    void Share(uint32_t payee,
               uint64_t weight = lotus::v2::node::POOL_SHARE_WEIGHT_UNIT) {
        const uint64_t before = unpaid.weight;
        AddPoolShare(state.unpaid, round, Payee(payee), weight);
        holds &= unpaid.weight == before + weight;
        work[payee] += weight;
        added += weight;
    }

    /** The pool finds a block. @return who it pays */
    std::vector<PoolPayment> Block() {
        max_backlog = std::max(max_backlog, unpaid.weight);
        backlog_sum += double(unpaid.weight);
        max_recipients = std::max(max_recipients, unpaid.work.size());
        const PoolSettlement s = ComputePoolSettlement(
            unpaid, round, Atoms(SIM_REWARD), max_outputs, Atoms(SIM_DUST));
        // Each share is paid once: what a block pays for is taken, whole.
        holds &= SettlementHolds(unpaid, s, SIM_REWARD, max_outputs, SIM_DUST);
        for (const PoolPayment &payment : s.payments) {
            pay[Number(payment.payee)] += uint64_t(payment.amount / SATOSHI);
        }
        for (const PoolWork &item : s.paid) {
            paid += item.weight;
            max_wait = std::max(max_wait, round - item.round);
            wait_sum += double(item.weight) * (round - item.round);
        }
        for (const PoolWork &item : s.dropped) {
            dropped += item.weight;
        }
        std::vector<PoolWork> taken = s.paid;
        taken.insert(taken.end(), s.dropped.begin(), s.dropped.end());
        ++blocks;
        state.pending.push_back(
            {BlockHash{ArithToUint256(arith_uint256{blocks})}, int32_t(blocks),
             std::move(taken), {}});
        holds &= ReconcilePoolUnpaid(
            state, [](const BlockHash &) { return true; }, int(blocks));
        holds &= added == paid + dropped + unpaid.weight;
        return s.payments;
    }

    /** What the payees were paid for a unit of work, over the pool's. */
    double Ratio(uint32_t first, uint32_t count) const {
        uint64_t group_work = 0, group_pay = 0, all_pay = 0;
        for (uint32_t i = 0; i < work.size(); ++i) {
            all_pay += pay[i];
            if (i >= first && i < first + count) {
                group_work += work[i];
                group_pay += pay[i];
            }
        }
        return (double(group_pay) / double(all_pay)) /
               (double(group_work) / double(added));
    }
    std::pair<double, double> RatioRange(uint32_t first, uint32_t count) const {
        double low = 1e9, high = 0;
        for (uint32_t i = first; i < first + count; ++i) {
            const double ratio = Ratio(i, 1);
            low = std::min(low, ratio);
            high = std::max(high, ratio);
        }
        return {low, high};
    }
    double MeanWait() const { return wait_sum / double(paid); }
    /** The mean unpaid weight at a block, in mean rounds of work. */
    double MeanBacklogRounds() const {
        return (backlog_sum / double(blocks)) / (double(added) / double(blocks));
    }
    double MaxBacklogRounds() const {
        return double(max_backlog) / (double(added) / double(blocks));
    }
};

/** Picks a miner in proportion to its hash rate. */
struct Miners {
    std::vector<uint64_t> upto;
    explicit Miners(const std::vector<uint64_t> &rates) {
        uint64_t sum = 0;
        for (const uint64_t rate : rates) {
            upto.push_back(sum += rate);
        }
    }
    uint32_t Pick(std::mt19937_64 &rng) const {
        return uint32_t(std::upper_bound(upto.begin(), upto.end(),
                                         rng() % upto.back()) -
                        upto.begin());
    }
};

/**
 * Run a pool for a number of blocks. Each share is a block with one chance
 * in shares_per_block. payee_of says which payee the miner's share is for,
 * or nothing when the miner is not mining; it is given how many shares the
 * other miners could have found since the last block.
 */
void RunPool(PoolSim &sim, std::mt19937_64 &rng, const Miners &miners,
             uint64_t shares_per_block, uint32_t blocks,
             const std::function<std::optional<uint32_t>(uint32_t, uint64_t)>
                 &payee_of = [](uint32_t miner, uint64_t) { return miner; }) {
    for (uint32_t block = 0; block < blocks; ++block) {
        for (uint64_t since = 0;; ++since) {
            const auto payee = payee_of(miners.Pick(rng), since);
            if (!payee) {
                continue;
            }
            sim.Share(*payee);
            if (rng() % shares_per_block == 0) {
                break;
            }
        }
        sim.Block();
    }
}

std::string Describe(const PoolSim &sim) {
    return strprintf("wait mean %.1f max %u blocks; backlog mean %.1f max "
                     "%.1f rounds; recipients at most %u",
                     sim.MeanWait(), sim.max_wait, sim.MeanBacklogRounds(),
                     sim.MaxBacklogRounds(), sim.max_recipients);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pool_payout_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(worker_output_capacity) {
    // A pool coinbase with three required outputs is 59 + 4 + 3 * 45 bytes
    // and has room for 217 more outputs in the 10,000 bytes.
    BOOST_CHECK_EQUAL(PoolWorkerOutputCapacity(198, 3, 45), 217U);
    BOOST_CHECK_EQUAL(PoolWorkerOutputCapacity(63, 0, 45), 220U);
    // A longer coinbase message leaves room for fewer.
    BOOST_CHECK_EQUAL(PoolWorkerOutputCapacity(198 + 5000, 3, 45), 106U);
    BOOST_CHECK_EQUAL(PoolWorkerOutputCapacity(9'953, 0, 45), 1U);
    BOOST_CHECK_EQUAL(PoolWorkerOutputCapacity(9'954, 0, 45), 0U);
    BOOST_CHECK_EQUAL(PoolWorkerOutputCapacity(20'000, 0, 45), 0U);
    // Never more than the 256 outputs of a transaction less the required.
    BOOST_CHECK_EQUAL(PoolWorkerOutputCapacity(100, 3, 10), 253U);
    BOOST_CHECK_EQUAL(PoolWorkerOutputCapacity(100, 256, 10), 0U);
    // Whatever the capacity says fits.
    for (uint64_t base : {63U, 198U, 4000U, 9000U}) {
        const size_t count = PoolWorkerOutputCapacity(base, 3, 45);
        BOOST_CHECK_LE(base + 2 + count * 45, lotus::v2::MAX_COINBASE_BYTES);
        BOOST_CHECK_LE(3 + count, lotus::v2::MAX_TX_OUTPUTS);
    }
}

BOOST_AUTO_TEST_CASE(a_block_pays_everyone_for_an_eighth_of_their_work) {
    // The oldest of each recipient's own work, by weight, whatever its age.
    PoolSettlement s = Settle(Unpaid({{Payee(1), 0, 80},
                                      {Payee(2), 0, 10},
                                      {Payee(2), 1, 230},
                                      {Payee(3), 1, 320}}),
                              2, 1001, 217, 1);
    BOOST_CHECK(s.paid == (std::vector<PoolWork>{{Payee(1), 0, 10},
                                                 {Payee(2), 0, 10},
                                                 {Payee(2), 1, 20},
                                                 {Payee(3), 1, 40}}));
    // The odd atom goes to the most work paid.
    BOOST_CHECK(s.payments == Payments({{1, 125}, {2, 375}, {3, 501}}));
    BOOST_CHECK(s.dropped.empty());

    // The split is exact with weights as large as they get, and the odd
    // atoms go to the lowest payee of equals.
    const uint64_t big = (uint64_t{1} << 59) - 1;
    const int64_t reward = 2'100'000'000'000'001;
    s = Settle(Unpaid({{Payee(1), 0, big}, {Payee(2), 0, big}, {Payee(3), 0, big}}),
               1, reward, 217, 546);
    BOOST_CHECK(s.payments == Payments({{1, reward - 2 * (reward / 3)},
                                        {2, reward / 3},
                                        {3, reward / 3}}));

    // An eighth is rounded up, so the last of the work is paid.
    s = Settle(Unpaid({{Payee(1), 0, 1}, {Payee(2), 0, 9}}), 0, 1000, 217, 1);
    BOOST_CHECK(s.paid ==
                (std::vector<PoolWork>{{Payee(1), 0, 1}, {Payee(2), 0, 2}}));
    BOOST_CHECK(s.payments == Payments({{1, 333}, {2, 667}}));

    // Nothing to pay with, nowhere to pay or nothing to pay for.
    const PoolUnpaid some = Unpaid({{Payee(1), 0, 8}});
    for (const PoolSettlement &none :
         {Settle(some, 500, 545, 217, 546), Settle(some, 500, 0, 217, 0),
          Settle(some, 500, 1000, 0, 546), Settle(PoolUnpaid{}, 500, 1000, 217, 546)}) {
        BOOST_CHECK(none.payments.empty() && none.paid.empty() &&
                    none.dropped.empty());
    }
}

BOOST_AUTO_TEST_CASE(the_most_owed_go_first_when_not_all_fit) {
    const PoolUnpaid unpaid = Unpaid({{Payee(1), 2, 100},
                                      {Payee(2), 1, 800},
                                      {Payee(3), 0, 8}});
    // However long each has waited.
    BOOST_CHECK(Settle(unpaid, 3, 1140, 3, 1).payments ==
                Payments({{1, 130}, {2, 1000}, {3, 10}}));
    BOOST_CHECK(Settle(unpaid, 3, 1130, 2, 1).payments ==
                Payments({{1, 130}, {2, 1000}}));
    BOOST_CHECK(Settle(unpaid, 3, 1140, 1, 1).payments ==
                Payments({{2, 1140}}));
    // Of equals the one with the oldest work, then the lowest payee.
    BOOST_CHECK(Settle(Unpaid({{Payee(1), 2, 50}, {Payee(4), 1, 50},
                               {Payee(3), 1, 50}}),
                       3, 1000, 1, 1)
                    .payments == Payments({{3, 1000}}));
}

// Equal miners are all paid in the end, however many there are.
BOOST_AUTO_TEST_CASE(everyone_that_mines_on_is_paid) {
    for (const auto &[miners, most] :
         {std::pair<uint32_t, uint32_t>{218, 30}, {1000, 100}, {16384, 260}}) {
        std::mt19937_64 rng{10};
        PoolSim sim{miners};
        std::vector<uint32_t> last(miners);
        uint32_t all_paid = 0, longest = 0;
        for (uint32_t block = 1; block <= most; ++block) {
            for (uint32_t n = 0; n < miners; ++n) {
                sim.Share(n, 1000 + rng() % 100'000);
            }
            for (const PoolPayment &payment : sim.Block()) {
                uint32_t &when = last[Number(payment.payee)];
                longest = std::max(longest, block - when);
                when = block;
            }
            if (all_paid == 0 &&
                *std::min_element(last.begin(), last.end()) > 0) {
                all_paid = block;
            }
        }
        BOOST_TEST_MESSAGE(strprintf(
            "%u miners: all paid within %u blocks, longest between payments %u",
            miners, all_paid, longest));
        BOOST_CHECK_GT(all_paid, 0U);
        BOOST_CHECK(sim.holds);
    }
}

// Addresses with next to no work take nothing from those who mine.
BOOST_AUTO_TEST_CASE(throwaway_addresses_are_not_paid_before_miners) {
    for (const uint32_t addresses : {200U, 1000U, 5000U, 16'000U}) {
        std::mt19937_64 rng{11};
        PoolSim sim{40 + addresses};
        const Miners miners{std::vector<uint64_t>(40, 1)};
        RunPool(sim, rng, miners, 2000, 20);
        for (uint32_t n = 0; n < addresses; ++n) {
            sim.Share(40 + n, 65);
        }
        const uint64_t before =
            std::accumulate(sim.pay.begin(), sim.pay.end(), uint64_t{0});
        RunPool(sim, rng, miners, 2000, 100);
        const uint64_t all =
            std::accumulate(sim.pay.begin(), sim.pay.end(), uint64_t{0}) - before;
        const uint64_t taken =
            std::accumulate(sim.pay.begin() + 40, sim.pay.end(), uint64_t{0});
        BOOST_TEST_MESSAGE(strprintf(
            "%u addresses with %.5f%% of the work are paid %.5f%%", addresses,
            100.0 * 65 * addresses / (100.0 * 2000 * 65536),
            100.0 * double(taken) / double(all)));
        BOOST_CHECK(sim.holds);
        BOOST_CHECK_LT(double(taken), 0.001 * double(all));
    }
}

// How long a small miner waits among more larger ones than a block can pay.
BOOST_AUTO_TEST_CASE(a_small_miner_among_many_larger_ones) {
    for (const uint32_t larger : {230U, 1000U}) {
        for (const uint32_t times : {1U, 10U}) {
            // Miner 0 has 1/times of the work of each of the others in a
            // block, and miner 1 as much until block 100, when it stops.
            PoolSim sim{larger + 2};
            std::mt19937_64 rng{12};
            uint32_t last = 0, longest = 0, payments = 0, stopped_paid = 0;
            const uint32_t blocks = 1500;
            for (uint32_t block = 1; block <= blocks; ++block) {
                sim.Share(0, 1'000'000 / times);
                if (block <= 100) {
                    sim.Share(1, 1'000'000 / times);
                }
                for (uint32_t n = 2; n < larger + 2; ++n) {
                    sim.Share(n, 1'000'000 + rng() % 1000);
                }
                for (const PoolPayment &payment : sim.Block()) {
                    if (payment.payee == Payee(0)) {
                        longest = std::max(longest, block - last);
                        last = block;
                        ++payments;
                    }
                    stopped_paid += payment.payee == Payee(1) && block > 100;
                }
            }
            BOOST_TEST_MESSAGE(strprintf(
                "a miner %u times smaller among %u: longest wait %u blocks, "
                "paid %u times in %u, waiting %u at the end; one that stops "
                "is paid %u times after",
                times, larger, longest, payments, blocks, blocks - last,
                stopped_paid));
            BOOST_CHECK(sim.holds);
            BOOST_CHECK_GT(payments, 0U);
            BOOST_CHECK_LE(longest, 500U);
        }
    }
}

BOOST_AUTO_TEST_CASE(work_worth_less_than_dust_waits_and_expires) {
    // Payee 1's eighth is worth less than the dust limit of 100 atoms and
    // all its work is not: it is paid for all of it.
    PoolSettlement s = Settle(Unpaid({{Payee(1), 0, 20}, {Payee(2), 0, 780}}),
                              1, 1000, 217, 100);
    BOOST_CHECK(s.paid == (std::vector<PoolWork>{{Payee(1), 0, 20},
                                                 {Payee(2), 0, 98}}));
    BOOST_CHECK(s.payments == Payments({{1, 169}, {2, 831}}));

    // All its work is worth less too: it is not paid and keeps its work.
    const PoolUnpaid unpaid = Unpaid({{Payee(1), 0, 9}, {Payee(2), 0, 791}});
    s = Settle(unpaid, 1, 1000, 217, 100);
    BOOST_CHECK(s.payments == Payments({{2, 1000}}));
    BOOST_CHECK(s.paid == (std::vector<PoolWork>{{Payee(2), 0, 99}}));
    BOOST_CHECK(s.dropped.empty());

    // Its work is kept for 128 pool blocks and then dropped.
    BOOST_CHECK(Settle(unpaid, 128, 1000, 217, 100).dropped.empty());
    s = Settle(unpaid, 129, 1000, 217, 100);
    BOOST_CHECK(s.dropped == (std::vector<PoolWork>{{Payee(1), 0, 9}}));
    BOOST_CHECK(s.payments == Payments({{2, 1000}}));
    // Whether or not a block has room for it.
    BOOST_CHECK(Settle(unpaid, 129, 1000, 1, 100).dropped == s.dropped);
    // Only what is that old, and only while it is worth less than dust.
    s = Settle(Unpaid({{Payee(1), 0, 5}, {Payee(1), 100, 4}, {Payee(2), 0, 791}}),
               129, 1000, 217, 100);
    BOOST_CHECK(s.dropped == (std::vector<PoolWork>{{Payee(1), 0, 5}}));
    s = Settle(Unpaid({{Payee(1), 0, 20}, {Payee(2), 300, 780}}), 400, 1000,
               217, 100);
    BOOST_CHECK(s.dropped.empty());
    BOOST_CHECK(s.payments == Payments({{1, 169}, {2, 831}}));

    // No more recipients than the reward has dust limits for.
    s = Settle(Unpaid({{Payee(1), 0, 8}, {Payee(2), 0, 8}}), 1, 150, 217, 100);
    BOOST_CHECK(s.payments == Payments({{1, 150}}));
    BOOST_CHECK(s.paid == (std::vector<PoolWork>{{Payee(1), 0, 1}}));
}

BOOST_AUTO_TEST_CASE(unpaid_work_is_bounded) {
    using namespace lotus::v2::node;
    // A recipient's work is kept by round for sixteen rounds; later shares
    // join its newest.
    PoolUnpaid unpaid;
    for (uint32_t round = 0; round < 20; ++round) {
        AddPoolShare(unpaid, round, Payee(1), 10);
    }
    BOOST_CHECK_EQUAL(unpaid.work.at(Payee(1)).size(),
                      POOL_UNPAID_ROUNDS_PER_PAYEE);
    BOOST_CHECK_EQUAL(unpaid.work.at(Payee(1)).at(15), 50U);
    BOOST_CHECK_EQUAL(unpaid.weight, 200U);
    AddPoolShare(unpaid, 3, Payee(1), 0);
    BOOST_CHECK_EQUAL(unpaid.weight, 200U);

    // No more recipients than the limit: a new one takes the place of the
    // least unpaid work if its share is heavier, and is not recorded if
    // not.
    unpaid = PoolUnpaid{};
    for (uint32_t n = 0; n < POOL_UNPAID_MAX_PAYEES; ++n) {
        AddPoolShare(unpaid, n < 100 ? 0 : 1, Payee(n), n == 7 ? 3 : 5);
    }
    const uint64_t full = unpaid.weight;
    AddPoolShare(unpaid, 2, Payee(100'000), 3);
    BOOST_CHECK(!unpaid.work.contains(Payee(100'000)));
    BOOST_CHECK_EQUAL(unpaid.weight, full);
    AddPoolShare(unpaid, 2, Payee(100'000), 4);
    BOOST_CHECK(unpaid.work.contains(Payee(100'000)));
    BOOST_CHECK(!unpaid.work.contains(Payee(7)));
    BOOST_CHECK_EQUAL(unpaid.weight, full + 1);
    // Of equal weights the newest work goes, then the highest payee.
    AddPoolShare(unpaid, 2, Payee(100'001), 6);
    BOOST_CHECK(!unpaid.work.contains(Payee(100'000)));
    AddPoolShare(unpaid, 2, Payee(100'002), 6);
    BOOST_CHECK(!unpaid.work.contains(Payee(POOL_UNPAID_MAX_PAYEES - 1)));
    BOOST_CHECK_EQUAL(unpaid.work.size(), POOL_UNPAID_MAX_PAYEES);
    // A recipient that has work is always recorded.
    AddPoolShare(unpaid, 2, Payee(3), 1);
    BOOST_CHECK_EQUAL(unpaid.work.at(Payee(3)).at(2), 1U);

    // The total stays below the limit.
    unpaid = PoolUnpaid{};
    AddPoolShare(unpaid, 0, Payee(1), POOL_UNPAID_MAX_WEIGHT - 1);
    AddPoolShare(unpaid, 0, Payee(2), 1);
    BOOST_CHECK_EQUAL(unpaid.weight, POOL_UNPAID_MAX_WEIGHT - 1);
    BOOST_CHECK(!unpaid.work.contains(Payee(2)));
    RestorePoolWork(unpaid, {{Payee(2), 0, 1}});
    BOOST_CHECK(!unpaid.work.contains(Payee(2)));

    // Taking work and putting it back leaves what was there.
    const PoolUnpaid before = Unpaid({{Payee(1), 0, 80},
                                      {Payee(2), 0, 80},
                                      {Payee(2), 1, 160}});
    unpaid = before;
    const auto taken = TakePoolWork(
        unpaid, {{Payee(1), 0, 80}, {Payee(2), 1, 200}, {Payee(3), 0, 5},
                 {Payee(2), 7, 5}});
    BOOST_CHECK(taken == (std::vector<PoolWork>{{Payee(1), 0, 80},
                                                {Payee(2), 1, 160}}));
    BOOST_CHECK(unpaid == Unpaid({{Payee(2), 0, 80}}));
    RestorePoolWork(unpaid, taken);
    BOOST_CHECK(unpaid == before);
}

// (a) Pay in proportion to work, (b) every share paid, with the longest
// wait, and (g) the backlog with more miners than outputs.
BOOST_AUTO_TEST_CASE(pay_is_in_proportion_to_work) {
    {
        std::mt19937_64 rng{1};
        PoolSim sim{1000};
        RunPool(sim, rng, Miners{std::vector<uint64_t>(1000, 1)}, 3000, 2000);
        const auto [low, high] = sim.RatioRange(0, 1000);
        BOOST_TEST_MESSAGE(strprintf("1,000 equal miners: each paid %.3f to "
                                     "%.3f of its work; %s",
                                     low, high, Describe(sim)));
        BOOST_CHECK(sim.holds);
        BOOST_CHECK_GT(low, 0.97);
        BOOST_CHECK_LT(high, 1.03);
        BOOST_CHECK_LE(sim.max_wait, 100U);
        BOOST_CHECK_EQUAL(sim.dropped, 0U);
    }
    {
        // One miner with nine tenths of the hash rate and 999 small ones.
        std::mt19937_64 rng{2};
        std::vector<uint64_t> rates(1000, 1);
        rates[0] = 8991;
        PoolSim sim{1000};
        RunPool(sim, rng, Miners{rates}, 3000, 3000);
        const auto [low, high] = sim.RatioRange(1, 999);
        BOOST_TEST_MESSAGE(strprintf(
            "90%% miner: paid %.4f of its work; the 999 small ones %.4f "
            "together, each %.3f to %.3f; %s",
            sim.Ratio(0, 1), sim.Ratio(1, 999), low, high, Describe(sim)));
        BOOST_CHECK(sim.holds);
        BOOST_CHECK_CLOSE(sim.Ratio(0, 1), 1.0, 0.5);
        BOOST_CHECK_CLOSE(sim.Ratio(1, 999), 1.0, 3.0);
        BOOST_CHECK_GT(low, 0.9);
        BOOST_CHECK_LT(high, 1.1);
        BOOST_CHECK_LE(sim.max_wait, 150U);
        BOOST_CHECK_EQUAL(sim.dropped, 0U);
    }
    {
        // 300 miners whose hash rates span a factor of 1,000. The smallest
        // are paid when little work is left beside theirs, so a little more.
        std::mt19937_64 rng{3};
        std::vector<uint64_t> rates;
        for (int i = 0; i < 300; ++i) {
            rates.push_back(uint64_t(1000.0 * std::pow(10.0, 3.0 * i / 299)));
        }
        PoolSim sim{300};
        RunPool(sim, rng, Miners{rates}, 3000, 3000);
        std::string tenths;
        double low = 1e9, high = 0;
        for (uint32_t tenth = 0; tenth < 10; ++tenth) {
            const double ratio = sim.Ratio(tenth * 30, 30);
            tenths += strprintf(" %.3f", ratio);
            low = std::min(low, ratio);
            high = std::max(high, ratio);
        }
        const auto [each_low, each_high] = sim.RatioRange(0, 300);
        BOOST_TEST_MESSAGE(strprintf(
            "sizes spanning 1,000x: by tenth, smallest first:%s; each %.3f "
            "to %.3f; %s",
            tenths, each_low, each_high, Describe(sim)));
        BOOST_CHECK(sim.holds);
        BOOST_CHECK_GT(low, 0.97);
        BOOST_CHECK_LT(high, 1.2);
        BOOST_CHECK_LE(sim.max_wait, 300U);
        BOOST_CHECK_EQUAL(sim.dropped, 0U);
    }
    {
        // 5,000 equal miners: 23 times the outputs of a block.
        std::mt19937_64 rng{4};
        PoolSim sim{5000};
        RunPool(sim, rng, Miners{std::vector<uint64_t>(5000, 1)}, 10000, 800);
        const auto [low, high] = sim.RatioRange(0, 5000);
        BOOST_TEST_MESSAGE(strprintf("5,000 equal miners: each paid %.3f to "
                                     "%.3f of its work; %s",
                                     low, high, Describe(sim)));
        BOOST_CHECK(sim.holds);
        BOOST_CHECK_GT(low, 0.85);
        BOOST_CHECK_LT(high, 1.25);
        BOOST_CHECK_LE(sim.max_wait, 400U);
        BOOST_CHECK_LT(sim.MaxBacklogRounds(), 200.0);
        BOOST_CHECK_EQUAL(sim.dropped, 0U);
    }
}

// (h) A pool that finds blocks rarely, and one that finds them often.
BOOST_AUTO_TEST_CASE(pay_is_in_proportion_whether_blocks_are_rare_or_common) {
    for (const auto &[shares_per_block, blocks] :
         {std::pair<uint64_t, uint32_t>{20'000, 300}, {20, 100'000}}) {
        std::mt19937_64 rng{5};
        PoolSim sim{200};
        RunPool(sim, rng, Miners{std::vector<uint64_t>(200, 1)},
                shares_per_block, blocks);
        const auto [low, high] = sim.RatioRange(0, 200);
        BOOST_TEST_MESSAGE(strprintf(
            "%u shares a block, 200 miners, %u blocks: each paid %.3f to "
            "%.3f of its work; %s",
            shares_per_block, blocks, low, high, Describe(sim)));
        BOOST_CHECK(sim.holds);
        BOOST_CHECK_GT(low, 0.9);
        BOOST_CHECK_LT(high, 1.1);
        BOOST_CHECK_LE(sim.max_wait, 100U);
        BOOST_CHECK_EQUAL(sim.dropped, 0U);
    }
}

// (c) One miner's work under many addresses,
// and (d) a new address for every block.
BOOST_AUTO_TEST_CASE(no_gain_from_many_addresses) {
    {
        // The miner with nine tenths of the hash rate, among 999 small
        // ones, mines under 1,000 addresses. It gains a fifth.
        std::mt19937_64 rng{2};
        std::vector<uint64_t> rates(1999, 1);
        for (uint32_t i = 0; i < 1000; ++i) {
            rates[i] = 9;
        }
        PoolSim sim{1999};
        RunPool(sim, rng, Miners{rates}, 3000, 2000);
        const double ratio = sim.Ratio(0, 1000) / sim.Ratio(1000, 999);
        BOOST_TEST_MESSAGE(strprintf(
            "90%% miner under 1,000 addresses: paid %.4f of what the "
            "others are for the same work; %s",
            ratio, Describe(sim)));
        BOOST_CHECK(sim.holds);
        BOOST_CHECK_LT(ratio, 1.25);
    }
    // So many miners with 95% of the hash rate, and one with 5% that mines
    // under so many addresses.
    for (const uint32_t others : {40U, 200U, 1000U}) {
        for (const uint32_t addresses : {1U, 20U, 400U, 0U}) {
            std::mt19937_64 rng{6};
            std::vector<uint64_t> rates(others, 19'000 / others);
            rates.push_back(1000);
            const uint32_t blocks = 2000;
            PoolSim sim{others + std::max(addresses, blocks)};
            RunPool(sim, rng, Miners{rates}, 2000, blocks,
                    [&](uint32_t miner, uint64_t) -> std::optional<uint32_t> {
                        if (miner < others) {
                            return miner;
                        }
                        // No addresses: a new one for each block.
                        return others + (addresses ? uint32_t(rng() % addresses)
                                                   : sim.round);
                    });
            const double ratio =
                sim.Ratio(others, uint32_t(sim.work.size()) - others) /
                sim.Ratio(0, others);
            BOOST_TEST_MESSAGE(strprintf(
                "5%% miner among %u under %s: paid %.4f of what the others "
                "are for the same work; %s",
                others,
                addresses ? strprintf("%u addresses", addresses)
                          : std::string{"a new address each block"},
                ratio, Describe(sim)));
            BOOST_CHECK(sim.holds);
            BOOST_CHECK_LT(ratio, 1.03);
            if (sim.max_recipients <= sim.max_outputs) {
                BOOST_CHECK_CLOSE(ratio, 1.0, 1.5);
            }
            BOOST_CHECK_EQUAL(sim.dropped, 0U);
        }
    }
}

// (e) Mining only when it pays best, against mining all the time.
BOOST_AUTO_TEST_CASE(pool_hopping_gains_little) {
    // Ten steady miners with 95% of the hash rate and a hopper with 5%.
    // The steady miners find 300 shares a block.
    const uint64_t per_block = 300;
    std::vector<uint64_t> rates(10, 95);
    rates.push_back(50);
    const Miners miners{rates};
    struct Strategy {
        const char *name;
        //! Whether to mine, given the shares since the last block and the
        //! unpaid weight in rounds of work.
        std::function<bool(uint64_t, double)> mines;
        double most;
    };
    const std::vector<Strategy> strategies{
        {"only early in a round (leaves after 43.5% of the usual round)",
         [](uint64_t since, double) { return since < 130; }, 1.08},
        {"only late in a round (joins after 43.5% of the usual round)",
         [](uint64_t since, double) { return since >= 130; }, 1.0},
        {"only while the unpaid work is below 80% of the usual",
         [](uint64_t, double backlog) { return backlog < 6.4; }, 1.2},
        {"only while the unpaid work is below 60% of the usual",
         [](uint64_t, double backlog) { return backlog < 4.8; }, 1.35},
        {"both: early in a round and while the unpaid work is low",
         [](uint64_t since, double backlog) {
             return since < 130 && backlog < 6.4;
         },
         1.22},
    };
    for (const Strategy &strategy : strategies) {
        std::mt19937_64 rng{7};
        PoolSim sim{11};
        RunPool(sim, rng, miners, per_block, 15'000,
                [&](uint32_t miner, uint64_t since) -> std::optional<uint32_t> {
                    if (miner == 10 &&
                        !strategy.mines(
                            since,
                            double(sim.unpaid.weight) /
                                double(per_block *
                                       lotus::v2::node::POOL_SHARE_WEIGHT_UNIT))) {
                        return std::nullopt;
                    }
                    return miner;
                });
        const double gain = sim.Ratio(10, 1) / sim.Ratio(0, 10);
        BOOST_TEST_MESSAGE(strprintf(
            "hopper mining %s: paid %.3f of what steady miners are for the "
            "same work, mining %.0f%% of the time",
            strategy.name, gain,
            100.0 * 19.0 * double(sim.work[10]) /
                double(sim.added - sim.work[10])));
        BOOST_CHECK(sim.holds);
        BOOST_CHECK_LT(gain, strategy.most);
    }
}

// (f) A miner that stops is paid for all it did, and (b) so is everyone
// while the pool finds blocks.
BOOST_AUTO_TEST_CASE(a_miner_that_stops_is_paid_in_full) {
    std::mt19937_64 rng{8};
    std::vector<uint64_t> rates(400, 1);
    PoolSim sim{400};
    RunPool(sim, rng, Miners{rates}, 2000, 500);
    // Half of the miners stop.
    uint32_t last_unpaid = 0;
    for (uint32_t block = 0; block < 100; ++block) {
        RunPool(sim, rng, Miners{rates}, 2000, 1,
                [](uint32_t miner, uint64_t) { return miner / 2; });
        for (uint32_t n = 200; n < 400; ++n) {
            if (sim.unpaid.work.contains(Payee(n))) {
                last_unpaid = block + 1;
            }
        }
    }
    const auto [low, high] = sim.RatioRange(200, 200);
    BOOST_TEST_MESSAGE(strprintf(
        "200 of 400 miners stop: all are paid in full %u blocks later; "
        "each was paid %.3f to %.3f of its work",
        last_unpaid + 1, low, high));
    BOOST_CHECK(sim.holds);
    BOOST_CHECK_LE(last_unpaid, 100U);
    BOOST_CHECK_GT(low, 0.9);
    BOOST_CHECK_LT(high, 1.12);

    // The pool goes on with one share a block: everything else is paid.
    uint32_t blocks = 0;
    while (sim.unpaid.work.size() > 1 && blocks < 1000) {
        sim.Share(0);
        sim.Block();
        ++blocks;
    }
    BOOST_TEST_MESSAGE(strprintf(
        "all miners but one stop: all are paid in full after %u blocks",
        blocks));
    BOOST_CHECK(sim.holds);
    BOOST_CHECK_LE(blocks, 200U);
    BOOST_CHECK_EQUAL(sim.dropped, 0U);
}

// The bound on what is kept: throwaway addresses and work too small to pay.
BOOST_AUTO_TEST_CASE(throwaway_addresses_do_not_pile_up) {
    // 100 miners, and one share in a hundred is for an address that is used once.
    std::mt19937_64 rng{9};
    PoolSim sim{100 + 40'000};
    uint32_t next = 100;
    std::vector<uint64_t> rates(100, 9);
    rates.push_back(9);
    RunPool(sim, rng, Miners{rates}, 200, 1500,
            [&](uint32_t miner, uint64_t) -> std::optional<uint32_t> {
                return miner < 100 ? miner : next++;
            });
    BOOST_TEST_MESSAGE(strprintf(
        "%u addresses used once among 100 miners: miners paid %.4f of "
        "their work, the addresses %.4f; %s",
        next - 100, sim.Ratio(0, 100), sim.Ratio(100, 40'000), Describe(sim)));
    BOOST_CHECK(sim.holds);
    BOOST_CHECK_LT(sim.max_recipients, 2500U);
    BOOST_CHECK_CLOSE(sim.Ratio(0, 100), 1.0, 2.0);
    BOOST_CHECK_EQUAL(sim.dropped, 0U);

    // Work that never comes to be worth the dust limit is dropped 128
    // blocks on, and the rest is paid as before.
    PoolSim small{2};
    small.Share(1, 1);
    for (uint32_t block = 0; block < 140; ++block) {
        small.Share(0, 10'000'000'000);
        small.Block();
        BOOST_CHECK_EQUAL(small.unpaid.work.contains(Payee(1)), block < 129);
    }
    BOOST_CHECK(small.holds);
    BOOST_CHECK_EQUAL(small.dropped, 1U);
    BOOST_CHECK_EQUAL(small.pay[1], 0U);
    BOOST_CHECK_EQUAL(small.pay[0], 140U * SIM_REWARD);
}

BOOST_AUTO_TEST_CASE(unpaid_work_follows_the_pool_blocks_on_the_chain) {
    using lotus::v2::node::POOL_REORG_DEPTH;
    const BlockHash a{uint256S("aa")}, b{uint256S("bb")}, c{uint256S("cc")};
    std::set<BlockHash> chain;
    const auto on_chain = [&](const BlockHash &hash) {
        return chain.count(hash) > 0;
    };

    PoolUnpaidState state;
    state.unpaid = Unpaid({{Payee(1), 0, 80}, {Payee(2), 0, 80}});
    const PoolUnpaid start = state.unpaid;
    // Block a at height 10 pays for some of it; found, not yet on the chain.
    state.pending.push_back({a, 10, {{Payee(1), 0, 10}, {Payee(2), 0, 10}}, {}});
    BOOST_CHECK(!ReconcilePoolUnpaid(state, on_chain, 9));
    BOOST_CHECK(state.unpaid == start);
    BOOST_CHECK_EQUAL(state.round, 0U);

    // On the chain: its work is taken, once.
    chain = {a};
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 10));
    const PoolUnpaid after_a = Unpaid({{Payee(1), 0, 70}, {Payee(2), 0, 70}});
    BOOST_CHECK(state.unpaid == after_a);
    BOOST_CHECK_EQUAL(state.round, 1U);
    BOOST_CHECK(state.pending.empty());
    BOOST_CHECK(!ReconcilePoolUnpaid(state, on_chain, 10));
    // Blocks found by others change nothing.
    BOOST_CHECK(!ReconcilePoolUnpaid(state, on_chain, 30));

    // Two jobs on the next parent find blocks b and c; b is on the chain.
    AddPoolShare(state.unpaid, state.round, Payee(3), 40);
    const PoolUnpaid before_b = state.unpaid;
    state.pending.push_back({b, 31, {{Payee(1), 0, 70}}, {}});
    state.pending.push_back({c, 31, {{Payee(2), 0, 70}, {Payee(3), 1, 5}}, {}});
    chain = {a, b};
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 31));
    BOOST_CHECK(state.unpaid == Unpaid({{Payee(2), 0, 70}, {Payee(3), 1, 40}}));
    BOOST_CHECK_EQUAL(state.applied.size(), 2U);
    BOOST_CHECK_EQUAL(state.pending.size(), 1U);

    // The chain reorganises to c: b's work is put back and c's taken.
    chain = {a, c};
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 32));
    BOOST_CHECK(state.unpaid == Unpaid({{Payee(1), 0, 70}, {Payee(3), 1, 35}}));
    BOOST_CHECK_EQUAL(state.applied.back().hash, c);
    // And back, and then away from both.
    chain = {a, b};
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 33));
    BOOST_CHECK(state.unpaid == Unpaid({{Payee(2), 0, 70}, {Payee(3), 1, 40}}));
    chain = {a};
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 34));
    BOOST_CHECK(state.unpaid == before_b);
    // Rounds only count up: work is never older than it was.
    BOOST_CHECK_EQUAL(state.round, 4U);
    // All the way back to before a.
    chain = {};
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 9));
    BOOST_CHECK(state.unpaid ==
                Unpaid({{Payee(1), 0, 80}, {Payee(2), 0, 80}, {Payee(3), 1, 40}}));
    BOOST_CHECK(state.applied.empty());
    BOOST_CHECK_EQUAL(state.pending.size(), 3U);

    // A block pays for work that is gone by the time it is on the chain:
    // what is there is taken, and that is what is put back.
    chain = {a, b};
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 31));
    TakePoolWork(state.unpaid, {{Payee(2), 0, 60}});
    chain = {a, c};
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 31));
    BOOST_CHECK(state.unpaid == Unpaid({{Payee(1), 0, 70}, {Payee(3), 1, 35}}));
    BOOST_CHECK(state.applied.back().taken ==
                (std::vector<PoolWork>{{Payee(2), 0, 10}, {Payee(3), 1, 5}}));
    chain = {a};
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 31));
    BOOST_CHECK(state.unpaid == Unpaid({{Payee(1), 0, 70},
                                        {Payee(2), 0, 10},
                                        {Payee(3), 1, 40}}));

    // A block as deep as a coinbase matures is final and forgotten, on
    // the chain or not.
    chain = {a, b};
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 31));
    BOOST_CHECK(!ReconcilePoolUnpaid(state, on_chain, 10 + POOL_REORG_DEPTH - 1));
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 10 + POOL_REORG_DEPTH));
    BOOST_CHECK_EQUAL(state.applied.size(), 1U);
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 31 + POOL_REORG_DEPTH));
    BOOST_CHECK(state.applied.empty() && state.pending.empty());
    BOOST_CHECK(state.unpaid == Unpaid({{Payee(2), 0, 10}, {Payee(3), 1, 40}}));
}

// More miners than outputs, with the file written and read back at each step.
BOOST_AUTO_TEST_CASE(order_survives_restarts_and_reorgs) {
    const fs::path path = m_args.GetDataDirBase() / "pool_unpaid_shares.dat";
    const CMessageHeader::MessageMagic magic{{0xde, 0xad, 0xbe, 0xef}};
    const BlockHash block{uint256S("aa")}, orphan{uint256S("bb")};
    PoolSim sim{500};
    PoolUnpaidState state;
    for (int blocks = 0; blocks < 3; ++blocks) {
        for (uint32_t n = 0; n < 500; ++n) {
            sim.Share(n, 1000 + n);
        }
        if (blocks < 2) {
            sim.Block();
        }
    }
    state.round = sim.round;
    state.unpaid = sim.unpaid;

    const auto next = [&] {
        return ComputePoolSettlement(state.unpaid, state.round,
                                     Atoms(SIM_REWARD), 217, Atoms(SIM_DUST));
    };
    std::set<BlockHash> chain;
    const auto follow = [&] {
        BOOST_REQUIRE(WritePoolUnpaid(path, magic, state));
        state = *ReadPoolUnpaid(path, magic);
        return ReconcilePoolUnpaid(
            state, [&](const BlockHash &hash) { return chain.count(hash) > 0; },
            10);
    };
    const PoolSettlement first = next();
    const auto before = state.unpaid;
    const uint64_t weight = state.unpaid.weight;
    // Two blocks found with the same work, neither on the chain yet.
    state.pending = {{block, 10, first.paid, {}}, {orphan, 10, first.paid, {}}};
    BOOST_CHECK(!follow());
    BOOST_CHECK(next().payments == first.payments);
    chain = {block};
    BOOST_CHECK(follow());
    uint64_t taken = 0;
    for (const PoolWork &item : first.paid) {
        taken += item.weight;
    }
    BOOST_CHECK_EQUAL(state.unpaid.weight + taken, weight);
    // Off the chain, all is as it was; the other block pays the same.
    chain = {};
    BOOST_CHECK(follow());
    BOOST_CHECK(state.unpaid == before);
    BOOST_CHECK(next().payments == first.payments);
    chain = {orphan};
    BOOST_CHECK(follow());
    BOOST_CHECK_EQUAL(state.unpaid.weight + taken, weight);
}

// A job made before an upgrade names the rounds the former rule paid for: it
// takes the weight that its coinbase pays for, no more and no less.
BOOST_AUTO_TEST_CASE(a_job_from_before_the_upgrade_settles) {
    PoolUnpaidState state;
    state.round = 3;
    state.unpaid = Unpaid({{Payee(1), 0, 8},
                           {Payee(2), 0, 50},
                           {Payee(2), 1, 750},
                           {Payee(3), 2, 100}});
    const PoolUnpaid before = state.unpaid;
    state.pending.push_back(
        {BlockHash{uint256S("aa")}, 10,
         {{Payee(1), 0, 8}, {Payee(2), 0, 50}, {Payee(2), 1, 56}}, {}});
    // Found after a block of the new rule has paid payee 2.
    state.pending.push_back(
        {BlockHash{uint256S("bb")}, 9, {{Payee(2), 0, 50}, {Payee(2), 1, 50}}, {}});
    bool on = true;
    const auto on_chain = [&](const BlockHash &) { return on; };
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 10));
    BOOST_CHECK(state.unpaid == Unpaid({{Payee(2), 1, 644}, {Payee(3), 2, 100}}));
    on = false;
    BOOST_CHECK(ReconcilePoolUnpaid(state, on_chain, 10));
    BOOST_CHECK(state.unpaid == before);
}

BOOST_AUTO_TEST_CASE(unpaid_shares_file) {
    const fs::path path = m_args.GetDataDirBase() / "pool_unpaid_shares.dat";
    const CMessageHeader::MessageMagic magic{{0xde, 0xad, 0xbe, 0xef}};

    // No file is no unpaid shares yet.
    BOOST_CHECK(!ReadPoolUnpaid(path, magic));

    PoolUnpaidState state;
    state.round = 77;
    state.unpaid = Unpaid({{Payee(1), 70, 123'456'789},
                           {Payee(1), 76, 5},
                           {Payee(2), 3, uint64_t{1} << 61}});
    state.applied = {{BlockHash{uint256S("aa")}, 9, {{Payee(3), 60, 9}},
                      {{Payee(3), 60, 8}}}};
    state.pending = {{BlockHash{uint256S("bb")}, 10, {{Payee(1), 70, 4}}, {}}};
    const auto same = [](const PoolUnpaidState &x, const PoolUnpaidState &y) {
        const auto records = [](const std::vector<PoolBlockRecord> &v,
                                const std::vector<PoolBlockRecord> &w) {
            if (v.size() != w.size()) return false;
            for (size_t i = 0; i < v.size(); ++i) {
                if (v[i].hash != w[i].hash || v[i].height != w[i].height ||
                    v[i].work != w[i].work || v[i].taken != w[i].taken) {
                    return false;
                }
            }
            return true;
        };
        return x.round == y.round && x.unpaid == y.unpaid &&
               records(x.applied, y.applied) && records(x.pending, y.pending);
    };

    // What is written is what is read, and writing leaves nothing else.
    BOOST_REQUIRE(WritePoolUnpaid(path, magic, state));
    BOOST_CHECK(same(*ReadPoolUnpaid(path, magic), state));
    BOOST_REQUIRE(WritePoolUnpaid(path, magic, PoolUnpaidState{}));
    BOOST_CHECK(same(*ReadPoolUnpaid(path, magic), PoolUnpaidState{}));
    BOOST_REQUIRE(WritePoolUnpaid(path, magic, state));
    size_t files = 0;
    for (const auto &entry : fs::directory_iterator(path.parent_path())) {
        files += fs::PathToString(entry.path().filename()).starts_with("pool_unpaid");
    }
    BOOST_CHECK_EQUAL(files, 1U);

    const auto bytes = [&] {
        std::ifstream in{path, std::ios::binary};
        return std::string{std::istreambuf_iterator<char>{in}, {}};
    };
    const auto put = [&](const std::string &content) {
        std::ofstream out{path, std::ios::binary | std::ios::trunc};
        out << content;
    };
    const auto refused = [&](const std::string &why) {
        try {
            ReadPoolUnpaid(path, magic);
        } catch (const std::runtime_error &e) {
            const std::string message = e.what();
            return message.find("Cannot use the file of unpaid pool shares") !=
                       std::string::npos &&
                   message.find(why) != std::string::npos;
        }
        return false;
    };
    const std::string good = bytes();

    // Another network's file.
    BOOST_CHECK_EXCEPTION(
        ReadPoolUnpaid(path, CMessageHeader::MessageMagic{{1, 2, 3, 4}}),
        std::runtime_error, [](const std::runtime_error &e) {
            return std::string{e.what()}.find("another network") != std::string::npos;
        });

    // Another version of the file, otherwise well formed.
    {
        AutoFile file{fsbridge::fopen(path, "wb")};
        HashedSourceWriter hasher{file};
        hasher << magic << uint32_t{lotus::v2::node::POOL_UNPAID_FILE_VERSION + 1}
               << state;
        file << hasher.GetHash();
    }
    BOOST_CHECK(refused("version 2 and this node reads version 1"));

    // Weights that cannot be: none, or more than the limit together.
    for (const uint64_t weight : {uint64_t{0}, uint64_t{1} << 61}) {
        PoolUnpaidState bad = state;
        bad.unpaid.work[Payee(9)][1] = weight;
        AutoFile file{fsbridge::fopen(path, "wb")};
        HashedSourceWriter hasher{file};
        hasher << magic << lotus::v2::node::POOL_UNPAID_FILE_VERSION << bad;
        file << hasher.GetHash();
        file.fclose();
        BOOST_CHECK(refused("unpaid weight out of range"));
    }

    // Cut short anywhere, emptied, or damaged.
    for (const size_t keep : {size_t{0}, size_t{3}, size_t{7}, good.size() / 2,
                              good.size() - 33, good.size() - 1}) {
        put(good.substr(0, keep));
        BOOST_CHECK(refused(""));
    }
    std::string damaged = good;
    damaged[good.size() / 2] ^= 1;
    put(damaged);
    BOOST_CHECK(refused(""));
    damaged = good;
    damaged.back() ^= 1;
    put(damaged);
    BOOST_CHECK(refused("checksum"));

    // A pool does not start on a file it cannot use, and leaves it be.
    ArgsManager args;
    node::MiningPoolManager pool;
    BOOST_CHECK_EXCEPTION(
        pool.Configure(args, GetConfig(), path), std::runtime_error,
        [](const std::runtime_error &e) {
            return std::string{e.what()}.find(
                       "Cannot use the file of unpaid pool shares") !=
                   std::string::npos;
        });
    BOOST_CHECK(bytes() == damaged);
}

BOOST_AUTO_TEST_SUITE_END()
