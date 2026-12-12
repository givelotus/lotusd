// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/v2_outputs.h>
#include <node/mining_pool.h>

#include <arith_uint256.h>
#include <base58.h>
#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <config.h>
#include <consensus/amount.h>
#include <core_io.h>
#include <key.h>
#include <key_io.h>
#include <lotus_v2/header.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/transaction.h>
#include <lotus_v2/address.h>
#include <lotus_v2/output.h>
#include <node/context.h>
#include <node/snapshot.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <addresstype.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <future>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <thread>

namespace {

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
    return output.find_value("branch_root").get_str() == HexStr(AddressRoot(address));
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

struct MiningPoolTestSetup : TestChain100Setup {
    MiningPoolTestSetup() {
        m_node.args->ForceSetArg("-pooladdress", NativeAddress(coinbaseKey));
        auto pool = std::make_shared<node::MiningPoolManager>();
        pool->Configure(*m_node.args, GetConfig(),
                        node::PoolLedgerPath(*m_node.args));
        std::atomic_store(&m_node.mining_pool, std::move(pool));
    }
    ~MiningPoolTestSetup() { node::StopMiningPool(m_node); }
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

BOOST_AUTO_TEST_CASE(operator_commission_preserves_multi_worker_pplns_remainder) {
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
        else BOOST_FAIL("Unexpected PPLNS recipient");
    }
    BOOST_CHECK(paid_operator == final_job.operator_commission);
    BOOST_CHECK(paid_a + paid_b == final_job.worker_reward);
    BOOST_CHECK(paid_a + paid_b + paid_operator == final_job.block_reward);
    BOOST_CHECK_LE(std::abs((paid_a - 3 * paid_b) / SATOSHI), 2);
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

    BOOST_CHECK_EQUAL(job1.find_value("protocol").get_str(), "v2");
    BOOST_CHECK_EQUAL(job1.find_value("height").getInt<int>(), 101);
    BOOST_CHECK_EQUAL(job1.find_value("header_hex").get_str().size(),
                      lotus::v2::HEADER_SIZE * 2);
    BOOST_CHECK_EQUAL(job1.find_value("body_hash").get_str().size(), 64U);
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
    BOOST_CHECK_EQUAL(hdr1.nNonce, static_cast<uint64_t>(prefix1) << 40);

    // 3. Test automatic vardiff tightening on rapid share arrivals (< target_spacing)
    const uint64_t job1_id = job1.find_value("job_id_num").getInt<uint64_t>();
    const uint256 initial_target =
        uint256S(job1.find_value("share_target").get_str());
    const uint256 net_target =
        uint256S(job1.find_value("network_target").get_str());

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
    for (int i = 0; i < 4; ++i) {
        SetMockTime(GetTime() + 30);
        // Ensure current_target is above net_target or find any valid share
        const bool can_stay_above_net =
            UintToArith256(current_target) > UintToArith256(net_target);
        if (!can_stay_above_net) {
            pool.SetWorkerShareTarget("worker_alpha", initial_target, config);
            current_target = initial_target;
        }
        const uint64_t slow_nonce =
            FindShareNonce(hdr1, prefix1, current_target, net_target,
                           /*require_above_network_target=*/true, local_cursor);
        local_cursor = (slow_nonce & 0xFFFFFFFFFFULL) + 1;
        auto res = pool.SubmitShare(config, m_node, job1_id, "worker_alpha",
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
        uint256S(job.find_value("share_target").get_str());
    const uint256 net_target =
        uint256S(job.find_value("network_target").get_str());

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

    // 3. High-hash share -> rejected with "high-hash"
    const uint256 updated_target =
        uint256S(res_valid.find_value("share_target").get_str());
    const uint64_t high_hash_nonce =
        FindHighHashNonce(hdr, prefix, updated_target, 5000);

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
        uint256S(job.find_value("share_target").get_str());
    const uint256 net_target =
        uint256S(job.find_value("network_target").get_str());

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
    BOOST_CHECK_GT(wstats.find_value("pplns_weight").get_real(), 0.0);
    BOOST_CHECK_GT(
        wstats.find_value("newsletter_credits_usd_cents").get_real(), 0.0);
    BOOST_CHECK_EQUAL(
        wstats.find_value("subscription_unlocked").get_bool(), true);
}

BOOST_AUTO_TEST_CASE(pplns_multi_worker_coinbase_splitting_and_block_discovery) {
    const Config &config = GetConfig();
    const Consensus::Params &consensusParams =
        config.GetChainParams().GetConsensus();
    auto pool_ptr = node::GetMiningPool(m_node);
    auto &pool = *pool_ptr;
    pool.Reset();
    pool.Configure(*m_node.args, config);

    // Create two distinct miner addresses for PPLNS reward splitting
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
        uint256S(jobA.find_value("share_target").get_str());
    const uint256 net_target =
        uint256S(jobA.find_value("network_target").get_str());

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

    // Generate a new mining job and verify 75% / 25% PPLNS coinbase output split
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
    BOOST_CHECK_EQUAL(satsA, 3 * satsB);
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
        uint256S(split_job.find_value("share_target").get_str());
    const uint256 split_net_target =
        uint256S(split_job.find_value("network_target").get_str());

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
    BOOST_CHECK_EQUAL(
        pool_info.find_value("pplns_window_shares").getInt<uint64_t>(), 5U);
}

// Startup publication is per node. Neither an RPC-disabled nor an explicitly
// pool-disabled node instantiates the service; restarting creates fresh state.
BOOST_AUTO_TEST_CASE(node_owned_runtime_activation_and_isolation) {
    const Config &config = GetConfig();
    ArgsManager args_a, args_b;
    node::NodeContext a, b;
    a.args = &args_a;
    b.args = &args_b;
    // A started pool keeps its ledger in its node's data directory.
    for (const auto &[args, name] : {std::pair{&args_a, "a"}, std::pair{&args_b, "b"}}) {
        const fs::path datadir = m_args.GetDataDirBase() / name;
        fs::create_directories(datadir);
        args->ForceSetArg("-datadir", fs::PathToString(datadir));
    }
    node::StartMiningPool(a, config);
    BOOST_CHECK(!node::GetMiningPool(a));
    args_a.ForceSetArg("-server", "1");
    args_a.ForceSetArg("-miningpool", "0");
    node::StartMiningPool(a, config);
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
    args_b.ForceSetArg("-poolpplnswindow", "17");
    node::StartMiningPool(a, config);
    node::StartMiningPool(b,
                          config); // Default on, without explicit -miningpool.
    auto pa = node::GetMiningPool(a), pb = node::GetMiningPool(b);
    BOOST_REQUIRE(pa);
    BOOST_REQUIRE(pb);
    BOOST_CHECK(pa != pb);
    pa->SetWorkerShareTarget("isolated", uint256S("1234"), config);
    pa->SetPPLNSWindowSize(9);
    BOOST_CHECK_EQUAL(
        pa->GetPoolInfoJSON().find_value("active_workers").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(
        pb->GetPoolInfoJSON().find_value("active_workers").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(
        pb->GetPoolInfoJSON().find_value("pplns_window_max").getInt<int>(), 17);
    BOOST_CHECK_EQUAL(tableRPC.execute(config, request)
                          .find_value("pplns_window_max")
                          .getInt<int>(),
                      9);
    BOOST_CHECK_THROW(node::StartMiningPool(a, config), std::logic_error);
    node::InterruptMiningPool(a);
    BOOST_CHECK(!pa->IsEnabled());
    BOOST_CHECK(pb->IsEnabled());
    node::StopMiningPool(a);
    node::StopMiningPool(a); // Partial startup/shutdown is idempotent.
    BOOST_CHECK(!node::GetMiningPool(a));
    node::StartMiningPool(a, config);
    BOOST_CHECK(node::GetMiningPool(a) != pa);
    BOOST_CHECK_EQUAL(node::GetMiningPool(a)
                          ->GetPoolInfoJSON()
                          .find_value("active_workers")
                          .getInt<int>(),
                      0);
    BOOST_CHECK_EQUAL(node::GetMiningPool(a)
                          ->GetPoolInfoJSON()
                          .find_value("pplns_window_max")
                          .getInt<int>(),
                      1000);
}

BOOST_AUTO_TEST_CASE(concurrent_jobs_shares_configuration_and_stats) {
    const Config &config = GetConfig();
    auto pool = node::GetMiningPool(m_node);
    const auto job = pool->GetMiningJobJSON(config, m_node, "concurrent");
    CBlockHeader header;
    BOOST_REQUIRE(
        DecodeHexBlockHeader(header, job.find_value("header_hex").get_str()));
    const auto share_target =
        uint256S(job.find_value("share_target").get_str());
    const auto net_target =
        uint256S(job.find_value("network_target").get_str());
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
                pool->GetMiningJobJSON(config, m_node, "concurrent");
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
            local.ForceSetArg("-poolpplnswindow", "1000");
            for (int i = 0; i < 20; ++i) {
                try {
                    pool->Configure(local, config);
                    ++errors;
                } catch (const std::logic_error &error) {
                    if (std::string(error.what()) !=
                        "Mining pool configuration is frozen after first use") ++errors;
                }
                pool->SetTargetSpacingSec(5);
                pool->SetPPLNSWindowSize(1000);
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
        pool->GetPoolInfoJSON().find_value("pplns_window_shares").getInt<int>(),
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
        uint256S(job.find_value("share_target").get_str());
    const auto net_target =
        uint256S(job.find_value("network_target").get_str());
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
    BOOST_CHECK_EQUAL(int(a.block_found) + int(b.block_found), 1);
    BOOST_CHECK_EQUAL(
        pool->GetPoolInfoJSON().find_value("blocks_found").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(
        pool->GetPoolInfoJSON().find_value("pplns_window_shares").getInt<int>(),
        2);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveHeight(), 101);
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveTip()->GetBlockHash(),
                          a.block_found ? a.block_hash : b.block_hash);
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

// More workers than a coinbase has outputs: the pool hands out work, its
// blocks credit everyone and pay those that fit, and the ledger of what is
// still owed follows the chain and outlives the pool.
BOOST_AUTO_TEST_CASE(carried_balances_follow_the_chain) {
    using lotus::v2::node::ApplyPoolSettlement;
    using lotus::v2::node::PoolJob;
    using lotus::v2::node::PoolLedger;
    using lotus::v2::node::PoolWorker;
    const Config &config = GetConfig();
    auto pool_ptr = node::GetMiningPool(m_node);
    auto &pool = *pool_ptr;
    ChainstateManager &chainman = *m_node.chainman;
    const fs::path ledger_path = node::PoolLedgerPath(*m_node.args);

    const auto share = [&](const std::string &address, bool block) {
        PoolJob job;
        PoolWorker worker;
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

    const size_t workers = 230;
    std::vector<std::string> addresses;
    for (size_t i = 0; i < workers; ++i) {
        CKey key;
        key.MakeNewKey(true);
        addresses.push_back(NativeAddress(key));
        share(addresses.back(), /*block=*/false);
    }
    BOOST_CHECK(pool.GetLedger().empty());

    // Two jobs on the same parent are worked out from the same ledger, and
    // a job by itself changes nothing.
    PoolJob job, rival;
    PoolWorker job_worker, rival_worker;
    pool.GetMiningJobJSON(config, m_node, addresses[0], &job, &job_worker);
    pool.GetMiningJobJSON(config, m_node, addresses[1], &rival, &rival_worker);
    BOOST_REQUIRE(job.settlement && rival.settlement);
    BOOST_CHECK(*job.settlement == *rival.settlement);
    BOOST_CHECK(pool.GetLedger().empty());
    BOOST_CHECK(!fs::exists(ledger_path));

    // The coinbase credits every worker, pays as many as fit and is valid.
    const auto check_coinbase = [&](const PoolJob &j) {
        size_t credited = 0, paid = 0;
        Amount credit = Amount::zero(), payment = Amount::zero();
        for (const auto &item : *j.settlement) {
            credited += item.credit > Amount::zero();
            credit += item.credit;
            if (item.paid > Amount::zero()) {
                BOOST_REQUIRE_LT(paid, j.coinbase_tx->vout.size());
                BOOST_CHECK(j.coinbase_tx->vout[paid].vBranches.at(0) == item.payee);
                BOOST_CHECK(j.coinbase_tx->vout[paid].nValue == item.paid);
                payment += item.paid;
                ++paid;
            }
        }
        BOOST_CHECK_EQUAL(credited, workers);
        BOOST_CHECK(credit == j.worker_reward);
        BOOST_CHECK(payment == j.worker_reward);
        BOOST_CHECK(j.worker_reward + j.operator_commission == j.block_reward);
        BOOST_CHECK_LE(::GetSerializeSize(*j.coinbase_tx),
                       lotus::v2::MAX_COINBASE_BYTES);
        BOOST_CHECK_LE(j.coinbase_tx->vout.size(), lotus::v2::MAX_TX_OUTPUTS);
        // One more worker output would not fit.
        BOOST_CHECK_GT(::GetSerializeSize(*j.coinbase_tx) + 45,
                       lotus::v2::MAX_COINBASE_BYTES);
        return paid;
    };
    const size_t outputs = check_coinbase(job);
    BOOST_CHECK_GE(outputs, 215U);
    BOOST_CHECK_LT(outputs, workers);

    const auto find_block = [&](const PoolJob &j, const PoolWorker &worker,
                                const std::string &address) {
        const uint64_t nonce =
            FindShareNonce(j.header_134, worker.nonce_prefix,
                           worker.share_target, j.network_target, false);
        return pool.SubmitShare(config, m_node, j.job_id, address,
                                std::nullopt, nonce);
    };

    // The pool finds the block: the ledger is what the job said.
    const auto found = find_block(job, job_worker, addresses[0]);
    BOOST_REQUIRE(found.block_found);
    const CBlockIndex *first = tip();
    BOOST_REQUIRE(first->GetBlockHash() == found.block_hash);
    PoolLedger after_first;
    ApplyPoolSettlement(after_first, *job.settlement, first->nHeight);
    BOOST_CHECK(pool.GetLedger() == after_first);
    BOOST_CHECK(fs::exists(ledger_path));
    const UniValue info = pool.GetPoolInfoJSON();
    BOOST_CHECK_EQUAL(info.find_value("ledger_creditors").getInt<uint64_t>(),
                      workers - outputs);
    BOOST_CHECK_EQUAL(info.find_value("ledger_paid_ahead").getInt<uint64_t>(),
                      outputs);
    Amount owed = Amount::zero(), balance = Amount::zero();
    for (const auto &[payee, entry] : after_first) {
        owed += std::max(entry.balance, Amount::zero());
        balance += entry.balance;
    }
    BOOST_CHECK(balance == Amount::zero());
    BOOST_CHECK(owed > Amount::zero());
    BOOST_CHECK_EQUAL(info.find_value("ledger_owed_sats").getInt<int64_t>(),
                      owed / SATOSHI);
    for (const std::string &address : addresses) {
        const auto it = after_first.find(AddressRoot(address));
        BOOST_REQUIRE(it != after_first.end());
        const UniValue stats = pool.GetWorkerStatsJSON(address);
        BOOST_CHECK_EQUAL(
            stats.find_value("owed_sats").getInt<int64_t>() -
                stats.find_value("paid_ahead_sats").getInt<int64_t>(),
            it->second.balance / SATOSHI);
        BOOST_CHECK_EQUAL(stats.find_value("waiting_since_height").getInt<int>(),
                          it->second.since);
    }

    // The rival job's block is on a parent that is no longer the tip: it is
    // not submitted and changes nothing.
    BOOST_CHECK(!find_block(rival, rival_worker, addresses[1]).block_found);
    BOOST_CHECK(pool.GetLedger() == after_first);

    // Nor does a block somebody else finds.
    CreateAndProcessBlock({}, CScript() << OP_TRUE);
    pool.SyncLedger(chainman);
    BOOST_CHECK(pool.GetLedger() == after_first);

    // The pool's next block pays the workers the first could not.
    PoolJob second_job = share(addresses[2], /*block=*/true);
    const CBlockIndex *second = tip();
    check_coinbase(second_job);
    PoolLedger after_second = after_first;
    ApplyPoolSettlement(after_second, *second_job.settlement, second->nHeight);
    BOOST_CHECK(pool.GetLedger() == after_second);
    for (const std::string &address : addresses) {
        // Over the two blocks every worker was paid, and what it was paid
        // and is owed is what it was credited: nothing twice, nothing lost.
        Amount credit = Amount::zero(), paid = Amount::zero();
        for (const PoolJob *j : {&job, &second_job}) {
            for (const auto &item : *j->settlement) {
                if (item.payee == AddressRoot(address)) {
                    credit += item.credit;
                    paid += item.paid;
                }
            }
        }
        BOOST_CHECK(paid > Amount::zero());
        const auto it = after_second.find(AddressRoot(address));
        BOOST_CHECK(paid + (it == after_second.end() ? Amount::zero()
                                                     : it->second.balance) ==
                    credit);
    }

    // The second pool block is reorganised out, then the first.
    BlockValidationState state;
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(
        state, const_cast<CBlockIndex *>(second)));
    pool.SyncLedger(chainman);
    BOOST_CHECK(pool.GetLedger() == after_first);
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(
        state, const_cast<CBlockIndex *>(first)));
    pool.SyncLedger(chainman);
    BOOST_CHECK(pool.GetLedger().empty());
    // A job on the shorter chain is worked out from the ledger of that
    // chain: it pays what the first block's job paid.
    PoolJob replay;
    pool.GetMiningJobJSON(config, m_node, addresses[0], &replay);
    BOOST_CHECK_EQUAL(check_coinbase(replay), outputs);

    // The chain returns to both blocks.
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().ResetBlockFailureFlags(
            const_cast<CBlockIndex *>(first));
    }
    BOOST_REQUIRE(chainman.ActiveChainstate().ActivateBestChain(state));
    BOOST_REQUIRE(tip() == second);
    pool.SyncLedger(chainman);
    BOOST_CHECK(pool.GetLedger() == after_second);

    // A new pool on the same data directory owes the same, and still
    // follows the chain below its tip.
    node::MiningPoolManager restarted;
    restarted.Configure(*m_node.args, config, ledger_path);
    BOOST_CHECK(restarted.GetLedger() == after_second);
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(
        state, const_cast<CBlockIndex *>(second)));
    restarted.SyncLedger(chainman);
    BOOST_CHECK(restarted.GetLedger() == after_first);
    node::MiningPoolManager again;
    again.Configure(*m_node.args, config, ledger_path);
    BOOST_CHECK(again.GetLedger() == after_first);
}

BOOST_AUTO_TEST_SUITE_END()

// The ledger of carried balances: the one rule for what a pool block credits
// and pays, how the ledger follows the chain, and its file.
namespace {

using lotus::v2::node::ApplyPoolSettlement;
using lotus::v2::node::ComputePoolSettlement;
using lotus::v2::node::PoolBlockRecord;
using lotus::v2::node::PoolLedger;
using lotus::v2::node::PoolLedgerEntry;
using lotus::v2::node::PoolLedgerState;
using lotus::v2::node::PoolPayee;
using lotus::v2::node::PoolSettlement;
using lotus::v2::node::PoolSettlementItem;
using lotus::v2::node::PoolWindow;
using lotus::v2::node::PoolWorkerOutputCapacity;
using lotus::v2::node::ReadPoolLedger;
using lotus::v2::node::ReconcilePoolLedger;
using lotus::v2::node::UndoPoolSettlement;
using lotus::v2::node::WritePoolLedger;

/** Payees order as their numbers do. */
PoolPayee Payee(uint32_t number) {
    PoolPayee payee{};
    payee[0] = uint8_t(number >> 16);
    payee[1] = uint8_t(number >> 8);
    payee[2] = uint8_t(number);
    return payee;
}

Amount Atoms(int64_t atoms) {
    return atoms * SATOSHI;
}

Amount Balance(const PoolLedger &ledger, uint32_t number) {
    const auto it = ledger.find(Payee(number));
    return it == ledger.end() ? Amount::zero() : it->second.balance;
}

Amount Paid(const PoolSettlement &settlement, uint32_t number) {
    for (const PoolSettlementItem &item : settlement) {
        if (item.payee == Payee(number)) {
            return item.paid;
        }
    }
    return Amount::zero();
}

Amount Credit(const PoolSettlement &settlement, uint32_t number) {
    for (const PoolSettlementItem &item : settlement) {
        if (item.payee == Payee(number)) {
            return item.credit;
        }
    }
    return Amount::zero();
}

Amount TotalBalance(const PoolLedger &ledger) {
    Amount total = Amount::zero();
    for (const auto &[_, entry] : ledger) {
        total += entry.balance;
    }
    return total;
}

/**
 * One pool block: work out its settlement, check what every settlement must
 * satisfy, and enter it in the ledger.
 */
PoolSettlement PoolBlock(PoolLedger &ledger, const PoolWindow &window,
                         int64_t reward, size_t max_outputs, int64_t dust,
                         int32_t height) {
    const PoolLedger before = ledger;
    const PoolSettlement settlement = ComputePoolSettlement(
        ledger, window, Atoms(reward), max_outputs, Atoms(dust), height);
    // Working it out changes nothing, and twice gives the same.
    BOOST_CHECK(ledger == before);
    BOOST_CHECK(settlement ==
                ComputePoolSettlement(ledger, window, Atoms(reward),
                                      max_outputs, Atoms(dust), height));

    Amount credited = Amount::zero(), paid = Amount::zero();
    size_t outputs = 0;
    const PoolPayee *previous = nullptr;
    for (const PoolSettlementItem &item : settlement) {
        BOOST_CHECK(!previous || *previous < item.payee);
        previous = &item.payee;
        BOOST_CHECK(item.credit >= Amount::zero());
        BOOST_CHECK(item.paid == Amount::zero() || item.paid >= Atoms(dust));
        BOOST_CHECK_EQUAL(item.credit > Amount::zero(),
                          window.count(item.payee) > 0 &&
                              item.credit > Amount::zero());
        credited += item.credit;
        paid += item.paid;
        outputs += item.paid > Amount::zero();
    }
    if (!settlement.empty()) {
        // The block credits its whole reward and pays its whole reward.
        BOOST_CHECK(credited == Atoms(reward));
        BOOST_CHECK(paid == Atoms(reward));
        BOOST_CHECK_GE(outputs, 1U);
    }
    BOOST_CHECK_LE(outputs, max_outputs);

    const Amount total_before = TotalBalance(ledger);
    const auto undo = ApplyPoolSettlement(ledger, settlement, height);
    // What is owed in all is what was owed in all.
    BOOST_CHECK(TotalBalance(ledger) == total_before);
    for (const PoolSettlementItem &item : settlement) {
        const auto was = before.find(item.payee);
        const Amount carried =
            was == before.end() ? Amount::zero() : was->second.balance;
        const auto now = ledger.find(item.payee);
        const Amount balance =
            now == ledger.end() ? Amount::zero() : now->second.balance;
        BOOST_CHECK(balance == carried + item.credit - item.paid);
        if (now != ledger.end()) {
            // No balance of zero is kept, and a payee paid goes to the back.
            BOOST_CHECK(balance != Amount::zero());
            BOOST_CHECK_EQUAL(now->second.since,
                              item.paid > Amount::zero()
                                  ? height + 1
                                  : was == before.end() ? height
                                                        : was->second.since);
        }
    }
    // Taking it back restores the ledger exactly.
    PoolLedger restored = ledger;
    UndoPoolSettlement(restored, undo);
    BOOST_CHECK(restored == before);
    return settlement;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pool_ledger_tests, BasicTestingSetup)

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
        BOOST_CHECK_LE(base + 2 + count * 45, 10'000U);
    }
}

BOOST_AUTO_TEST_CASE(settlement_credit_is_exact) {
    // An empty ledger and one worker: it is credited and paid everything.
    PoolLedger ledger;
    auto settlement = PoolBlock(ledger, {{Payee(1), 7}}, 1'000'003, 217, 546, 10);
    BOOST_CHECK(settlement ==
                (PoolSettlement{{Payee(1), Atoms(1'000'003), Atoms(1'000'003)}}));
    BOOST_CHECK(ledger.empty());

    // 3 : 1 of 1,001 atoms is 750 and 250, and the atom left over goes to
    // the greater weight.
    settlement = PoolBlock(ledger, {{Payee(1), 3}, {Payee(2), 1}}, 1001, 217, 1, 11);
    BOOST_CHECK(Credit(settlement, 1) == Atoms(751));
    BOOST_CHECK(Credit(settlement, 2) == Atoms(250));
    BOOST_CHECK(Paid(settlement, 1) == Atoms(751));
    BOOST_CHECK(Paid(settlement, 2) == Atoms(250));
    BOOST_CHECK(ledger.empty());

    // Equal weights: the lowest payee takes the atoms left over.
    settlement = PoolBlock(
        ledger, {{Payee(5), 1}, {Payee(6), 1}, {Payee(7), 1}}, 1000, 217, 1, 12);
    BOOST_CHECK(Credit(settlement, 5) == Atoms(334));
    BOOST_CHECK(Credit(settlement, 6) == Atoms(333));
    BOOST_CHECK(Credit(settlement, 7) == Atoms(333));

    // Weights and rewards near the top of their ranges do not overflow.
    const uint64_t heavy = (uint64_t{1} << 48) * 1000;
    const int64_t all_money = 2'100'000'000'000'000;
    settlement = PoolBlock(ledger, {{Payee(1), heavy}, {Payee(2), heavy}, {Payee(3), 1}},
                           all_money, 217, 1, 13);
    // Each heavy payee's share rounds down to one atom under half, and the
    // two atoms left over go to the lower of them.
    BOOST_CHECK(Credit(settlement, 1) == Atoms(all_money / 2 + 1));
    BOOST_CHECK(Credit(settlement, 2) == Atoms(all_money / 2 - 1));
    BOOST_CHECK(Credit(settlement, 3) == Amount::zero());

    // Nothing is credited or paid when nothing can be paid.
    PoolLedger carried{{Payee(1), {Atoms(900), 3}}, {Payee(2), {Atoms(-900), 4}}};
    const PoolWindow window{{Payee(2), 1}};
    BOOST_CHECK(PoolBlock(carried, window, 545, 217, 546, 14).empty());
    BOOST_CHECK(PoolBlock(carried, window, 0, 217, 546, 14).empty());
    BOOST_CHECK(PoolBlock(carried, window, 1000, 0, 546, 14).empty());
    BOOST_CHECK(PoolBlock(carried, {}, 1000, 217, 546, 14).empty());
    BOOST_CHECK(PoolBlock(carried, {{Payee(2), 0}}, 1000, 217, 546, 14).empty());
    BOOST_CHECK_EQUAL(carried.size(), 2U);
}

BOOST_AUTO_TEST_CASE(settlement_below_dust_stays_owed) {
    // Payee 2 earns 100 atoms a block and the dust limit is 546. Its credit
    // stays owed; the block's reward is still all paid, so payee 1 is paid
    // ahead by as much.
    PoolLedger ledger;
    const PoolWindow window{{Payee(1), 99}, {Payee(2), 1}};
    for (int block = 1; block <= 5; ++block) {
        const auto settlement = PoolBlock(ledger, window, 10'000, 217, 546, block);
        BOOST_CHECK(Paid(settlement, 1) == Atoms(10'000));
        BOOST_CHECK(Paid(settlement, 2) == Amount::zero());
        BOOST_CHECK(Balance(ledger, 2) == Atoms(100 * block));
        BOOST_CHECK(Balance(ledger, 1) == Atoms(-100 * block));
        // It keeps its place: it has waited since it was first owed.
        BOOST_CHECK_EQUAL(ledger.at(Payee(2)).since, 1);
    }
    // The sixth block takes it to 600 atoms: it is paid all of it, and
    // payee 1 gets its credit less what it was paid ahead.
    const auto settlement = PoolBlock(ledger, window, 10'000, 217, 546, 6);
    BOOST_CHECK(Paid(settlement, 2) == Atoms(600));
    BOOST_CHECK(Paid(settlement, 1) == Atoms(9'400));
    BOOST_CHECK(ledger.empty());

    // A payee that stops mining below the dust limit stays owed.
    PoolBlock(ledger, window, 10'000, 217, 546, 7);
    for (int block = 8; block < 20; ++block) {
        PoolBlock(ledger, {{Payee(1), 1}}, 10'000, 217, 546, block);
    }
    BOOST_CHECK(Balance(ledger, 2) == Atoms(100));
    BOOST_CHECK(Balance(ledger, 1) == Atoms(-100));
}

BOOST_AUTO_TEST_CASE(settlement_pays_longest_waiting_first) {
    // Payees 1 and 2 stopped mining while owed; 9 was paid ahead; 3 mines.
    PoolLedger ledger{{Payee(1), {Atoms(500), 4}},
                      {Payee(2), {Atoms(800), 2}},
                      {Payee(9), {Atoms(-1300), 5}}};
    const PoolWindow window{{Payee(3), 1}};
    // 2 has waited longest and is paid in full. The reward runs out on 1,
    // which gets the rest and stays owed the difference. 3 is new and last.
    auto settlement = PoolBlock(ledger, window, 1000, 217, 10, 20);
    BOOST_CHECK(Paid(settlement, 2) == Atoms(800));
    BOOST_CHECK(Paid(settlement, 1) == Atoms(200));
    BOOST_CHECK(Paid(settlement, 3) == Amount::zero());
    BOOST_CHECK(Balance(ledger, 1) == Atoms(300));
    BOOST_CHECK(Balance(ledger, 3) == Atoms(1000));
    BOOST_CHECK_EQUAL(ledger.count(Payee(2)), 0U);
    // 3 has waited since block 20 and 1, paid in it, since after it.
    BOOST_CHECK_EQUAL(ledger.at(Payee(3)).since, 20);
    BOOST_CHECK_EQUAL(ledger.at(Payee(1)).since, 21);
    settlement = PoolBlock(ledger, window, 1000, 217, 10, 21);
    BOOST_CHECK(Paid(settlement, 3) == Atoms(1000));
    BOOST_CHECK(Paid(settlement, 1) == Amount::zero());
    settlement = PoolBlock(ledger, window, 1000, 217, 10, 22);
    BOOST_CHECK(Paid(settlement, 1) == Atoms(300));
    BOOST_CHECK(Paid(settlement, 3) == Atoms(700));
    // Everything owed has been paid once and only once.
    BOOST_CHECK(Balance(ledger, 1) == Amount::zero());
    BOOST_CHECK(Balance(ledger, 3) == Atoms(1300));
    BOOST_CHECK(Balance(ledger, 9) == Atoms(-1300));

    // Equal waits are broken by payee.
    PoolLedger equal{{Payee(7), {Atoms(600), 3}},
                     {Payee(6), {Atoms(600), 3}},
                     {Payee(9), {Atoms(-1200), 3}}};
    settlement = PoolBlock(equal, {{Payee(9), 1}}, 1000, 217, 10, 30);
    BOOST_CHECK(Paid(settlement, 6) == Atoms(600));
    BOOST_CHECK(Paid(settlement, 7) == Atoms(400));
}

BOOST_AUTO_TEST_CASE(settlement_remainder_below_dust_is_paid_ahead) {
    // After payee 1 is paid its 700 atoms, 300 are left: less than the dust
    // limit, so payee 2 (owed 5,000) cannot take them. They are paid ahead
    // to the payees this block credits, here payee 1 alone.
    PoolLedger ledger{{Payee(1), {Atoms(200), 1}},
                      {Payee(2), {Atoms(5000), 2}},
                      {Payee(9), {Atoms(-5200), 3}}};
    const auto settlement = PoolBlock(ledger, {{Payee(1), 1}, {Payee(9), 1}}, 1000, 217, 400, 10);
    BOOST_CHECK(Credit(settlement, 1) == Atoms(500));
    BOOST_CHECK(Paid(settlement, 1) == Atoms(1000));
    BOOST_CHECK(Paid(settlement, 2) == Amount::zero());
    BOOST_CHECK(Balance(ledger, 1) == Atoms(-300));
    BOOST_CHECK(Balance(ledger, 2) == Atoms(5000));
    BOOST_CHECK_EQUAL(ledger.at(Payee(2)).since, 2);
}

BOOST_AUTO_TEST_CASE(settlement_paid_ahead_follows_credit) {
    // Payees 1 and 2 are owed nothing but their credit; payee 3's credit is
    // below the dust limit. Its 100 atoms are paid ahead to 1 and 2 as
    // their credits are: 3 to 1.
    PoolLedger ledger;
    auto settlement = PoolBlock(
        ledger, {{Payee(1), 75}, {Payee(2), 25}, {Payee(3), 1}}, 10'100, 217, 546, 10);
    BOOST_CHECK(Credit(settlement, 3) == Atoms(100));
    BOOST_CHECK(Paid(settlement, 1) == Atoms(7'500 + 75));
    BOOST_CHECK(Paid(settlement, 2) == Atoms(2'500 + 25));

    // No payee is credited by the block: payee 1 stopped mining while owed
    // 400, and the only worker, 9, is behind by more than its credit. What
    // 1 is not owed of the reward goes to 9.
    ledger = {{Payee(1), {Atoms(400), 1}}, {Payee(9), {Atoms(-400), 2}}};
    settlement = PoolBlock(ledger, {{Payee(9), 1}}, 1000, 217, 700, 10);
    // 9's balance is 600, under the dust limit of 700; 1 is under it too.
    BOOST_CHECK(Paid(settlement, 9) == Atoms(1000));
    BOOST_CHECK(Paid(settlement, 1) == Amount::zero());

    ledger = {{Payee(1), {Atoms(1200), 1}}, {Payee(9), {Atoms(-1200), 2}}};
    settlement = PoolBlock(ledger, {{Payee(9), 1}}, 2000, 217, 900, 10);
    // 1 is owed 1,200, which leaves 800: below the dust limit, and 9, owed
    // -200, is no payee. 1 is paid 100 less so that 9 has an output.
    BOOST_CHECK(Paid(settlement, 1) == Atoms(1100));
    BOOST_CHECK(Paid(settlement, 9) == Atoms(900));
    BOOST_CHECK(Balance(ledger, 1) == Atoms(100));
    BOOST_CHECK(Balance(ledger, 9) == Atoms(-100));
    // 9 is a payee from the next block on, and 1 stays owed its 100.
    settlement = PoolBlock(ledger, {{Payee(9), 1}}, 2000, 217, 900, 11);
    BOOST_CHECK(Paid(settlement, 9) == Atoms(2000));
    BOOST_CHECK(Balance(ledger, 1) == Atoms(100));

    ledger = {{Payee(1), {Atoms(1000), 1}}, {Payee(9), {Atoms(-1000), 2}}};
    settlement = PoolBlock(ledger, {{Payee(9), 1}}, 1500, 217, 900, 10);
    // A reward under two dust limits cannot make two outputs: 1 waits.
    BOOST_CHECK(Paid(settlement, 9) == Atoms(1500));
    BOOST_CHECK(Paid(settlement, 1) == Amount::zero());
    BOOST_CHECK(Balance(ledger, 1) == Atoms(1000));
    BOOST_CHECK_EQUAL(ledger.at(Payee(1)).since, 1);

    ledger = {{Payee(1), {Atoms(1200), 1}}, {Payee(9), {Atoms(-1200), 2}}};
    settlement = PoolBlock(ledger, {{Payee(9), 1}}, 2100, 217, 900, 10);
    // With 900 left both are paid.
    BOOST_CHECK(Paid(settlement, 1) == Atoms(1200));
    BOOST_CHECK(Paid(settlement, 9) == Atoms(900));
    BOOST_CHECK(ledger.empty());

    // With one output, 1 gives way for want of an output.
    ledger = {{Payee(1), {Atoms(1200), 1}}, {Payee(9), {Atoms(-1200), 2}}};
    settlement = PoolBlock(ledger, {{Payee(9), 1}}, 2100, 1, 900, 10);
    BOOST_CHECK(Paid(settlement, 9) == Atoms(2100));
    BOOST_CHECK(Paid(settlement, 1) == Amount::zero());
}

BOOST_AUTO_TEST_CASE(settlement_gives_way_to_the_most_owed) {
    // Two outputs. The three longest-waiting payees are owed 10 atoms each;
    // payee 4 is owed 5,000. The two longest waiting cannot take the
    // reward, so the second gives way to payee 4. The first never does.
    PoolLedger ledger{{Payee(1), {Atoms(10), 1}},  {Payee(2), {Atoms(10), 1}},
                      {Payee(3), {Atoms(10), 1}},  {Payee(4), {Atoms(5000), 5}},
                      {Payee(9), {Atoms(-5030), 6}}};
    const PoolWindow window{{Payee(8), 1}};
    auto settlement = PoolBlock(ledger, window, 1000, 2, 5, 10);
    BOOST_CHECK(Paid(settlement, 1) == Atoms(10));
    BOOST_CHECK(Paid(settlement, 4) == Atoms(990));
    BOOST_CHECK(Paid(settlement, 2) == Amount::zero());
    settlement = PoolBlock(ledger, window, 1000, 2, 5, 11);
    BOOST_CHECK(Paid(settlement, 2) == Atoms(10));
    BOOST_CHECK(Paid(settlement, 4) == Atoms(990));
    // By now the worker, payee 8, is owed 3,000 and has waited longer than
    // payee 4, which was just paid: the two longest waiting take the reward.
    settlement = PoolBlock(ledger, window, 1000, 2, 5, 12);
    BOOST_CHECK(Paid(settlement, 3) == Atoms(10));
    BOOST_CHECK(Paid(settlement, 8) == Atoms(990));
    BOOST_CHECK(Paid(settlement, 4) == Amount::zero());
}

BOOST_AUTO_TEST_CASE(settlement_rotates_more_payees_than_outputs) {
    // 1,000 workers of equal weight and room for 217 outputs. The reward
    // does not divide evenly.
    const size_t workers = 1000, outputs = 217;
    const int64_t reward = 130'000'000'123, dust = 546;
    PoolWindow window;
    for (uint32_t i = 1; i <= workers; ++i) {
        window[Payee(i)] = 65'536;
    }
    PoolLedger ledger;
    std::map<PoolPayee, Amount> credited, paid;
    std::map<PoolPayee, int> last_paid;
    int longest_wait = 0;
    const int blocks = 60;
    Amount least = Amount::zero(), most = Amount::zero();
    for (int block = 1; block <= blocks; ++block) {
        const auto settlement = PoolBlock(ledger, window, reward, outputs, dust, block);
        size_t count = 0;
        for (const auto &item : settlement) {
            credited[item.payee] += item.credit;
            paid[item.payee] += item.paid;
            if (item.paid > Amount::zero()) {
                longest_wait = std::max(longest_wait, block - last_paid[item.payee]);
                last_paid[item.payee] = block;
                ++count;
            }
        }
        // Every output is used while more are owed than fit.
        BOOST_CHECK_EQUAL(count, outputs);
        for (const auto &[_, entry] : ledger) {
            least = std::min(least, entry.balance);
            most = std::max(most, entry.balance);
        }
    }
    // Every worker is paid, and none waits longer than the five blocks it
    // takes 217 outputs to go round 1,000 payees.
    BOOST_CHECK_EQUAL(last_paid.size(), workers);
    BOOST_CHECK_LE(longest_wait, 5);
    for (const auto &[payee, block] : last_paid) {
        BOOST_CHECK_GE(block, blocks - 5);
    }
    // What a worker was paid and what it is still owed are its credits.
    for (const auto &[payee, credit] : credited) {
        const auto it = ledger.find(payee);
        BOOST_CHECK(paid[payee] + (it == ledger.end() ? Amount::zero()
                                                      : it->second.balance) ==
                    credit);
    }
    // Nobody is ever owed, or paid ahead, more than five blocks' credit.
    const Amount per_block = Atoms(reward / int64_t(workers) + 1);
    BOOST_CHECK(most <= 5 * per_block);
    BOOST_CHECK(least >= -5 * per_block);
    BOOST_CHECK(TotalBalance(ledger) == Amount::zero());
}

BOOST_AUTO_TEST_CASE(settlement_pays_a_dominant_worker_every_block) {
    // One worker with nine tenths of the weight among 999 small ones. It
    // waits no longer than the others for an output, and the small ones are
    // not paid its credit ahead.
    const size_t outputs = 217;
    const int64_t reward = 130'000'000'000, dust = 546;
    PoolWindow window{{Payee(5000), 8'991}};
    for (uint32_t i = 1; i <= 999; ++i) {
        window[Payee(i)] = 1;
    }
    const Amount small_credit = Atoms(reward / 9'990);
    PoolLedger ledger;
    std::map<PoolPayee, int> last_paid;
    for (int block = 1; block <= 40; ++block) {
        const auto settlement = PoolBlock(ledger, window, reward, outputs, dust, block);
        BOOST_CHECK(Paid(settlement, 5000) >= Credit(settlement, 5000) - 5 * 999 * small_credit);
        for (const auto &item : settlement) {
            if (item.paid > Amount::zero()) {
                BOOST_CHECK_LE(block - last_paid[item.payee], 6);
                last_paid[item.payee] = block;
            }
        }
        for (const auto &[payee, entry] : ledger) {
            if (payee != Payee(5000)) {
                BOOST_CHECK(entry.balance >= -small_credit);
                BOOST_CHECK(entry.balance <= 6 * small_credit);
            }
        }
    }
    BOOST_CHECK_EQUAL(last_paid.size(), 1000U);
}

BOOST_AUTO_TEST_CASE(settlement_never_starves_a_payee_that_stopped) {
    // 300 workers of equal weight keep mining; payee 9999 stopped while owed
    // little more than the dust limit, and payee 9998 while owed less.
    const size_t outputs = 217;
    const int64_t reward = 130'000'000'000, dust = 546;
    PoolWindow window;
    for (uint32_t i = 1; i <= 300; ++i) {
        window[Payee(i)] = 1;
    }
    PoolLedger ledger;
    for (int block = 1; block <= 10; ++block) {
        PoolBlock(ledger, window, reward, outputs, dust, block);
    }
    ledger[Payee(9999)] = {Atoms(600), 11};
    ledger[Payee(9998)] = {Atoms(500), 11};
    ledger[Payee(1)].balance -= Atoms(1100);
    // Each pool block pays whoever has waited longest. Nothing joins the
    // ledger ahead of 9999 after block 11, so it is paid within as many
    // blocks as the ledger then has entries; here the outputs go round in
    // two.
    int paid_in = 0;
    for (int block = 11; block <= 30; ++block) {
        const auto settlement = PoolBlock(ledger, window, reward, outputs, dust, block);
        BOOST_CHECK(Paid(settlement, 9998) == Amount::zero());
        if (Paid(settlement, 9999) > Amount::zero()) {
            BOOST_CHECK_EQUAL(paid_in, 0);
            BOOST_CHECK(Paid(settlement, 9999) == Atoms(600));
            paid_in = block;
        }
    }
    BOOST_CHECK_GE(paid_in, 11);
    BOOST_CHECK_LE(paid_in, 13);
    BOOST_CHECK_EQUAL(ledger.count(Payee(9999)), 0U);
    BOOST_CHECK(Balance(ledger, 9998) == Atoms(500));

    // With one output for 50 payees the queue still moves: one block each.
    PoolWindow fifty;
    for (uint32_t i = 1; i <= 50; ++i) {
        fifty[Payee(i)] = 1;
    }
    PoolLedger narrow;
    std::map<PoolPayee, int> last_paid;
    for (int block = 1; block <= 200; ++block) {
        for (const auto &item : PoolBlock(narrow, fifty, 1'000'000, 1, 546, block)) {
            if (item.paid > Amount::zero()) {
                BOOST_CHECK_LE(block - last_paid[item.payee], 50);
                last_paid[item.payee] = block;
            }
        }
    }
    BOOST_CHECK_EQUAL(last_paid.size(), 50U);
}

BOOST_AUTO_TEST_CASE(ledger_follows_the_pool_blocks_on_the_chain) {
    // Blocks a and b were found on the same parent, so their settlements
    // were worked out from the same ledger; c was found on a.
    const PoolWindow window{{Payee(1), 60}, {Payee(2), 39}, {Payee(3), 1}};
    PoolLedger scratch;
    const auto settle_a = PoolBlock(scratch, window, 10'000, 1, 546, 101);
    const PoolLedger after_a = scratch;
    const auto settle_c = PoolBlock(scratch, window, 10'000, 1, 546, 102);
    const PoolLedger after_c = scratch;
    BOOST_CHECK(after_a != after_c);
    PoolLedger other;
    const auto settle_b =
        PoolBlock(other, {{Payee(2), 1}, {Payee(4), 1}}, 10'000, 1, 546, 101);
    const PoolLedger after_b = other;
    const BlockHash a{uint256S("0a")}, b{uint256S("0b")}, c{uint256S("0c")};

    PoolLedgerState state;
    state.pending = {{a, 101, settle_a, {}}, {b, 101, settle_b, {}}, {c, 102, settle_c, {}}};
    std::set<BlockHash> chain;
    int tip = 100;
    const auto reconcile = [&] {
        return ReconcilePoolLedger(
            state, [&](const BlockHash &hash) { return chain.count(hash) > 0; },
            tip);
    };
    const auto applied = [&] {
        std::vector<BlockHash> hashes;
        for (const PoolBlockRecord &record : state.applied) {
            hashes.push_back(record.hash);
        }
        return hashes;
    };

    // A block found that is not on the chain changes nothing.
    BOOST_CHECK(!reconcile());
    BOOST_CHECK(state.ledger.empty());

    // a joins the chain, then c.
    chain = {a};
    tip = 101;
    BOOST_CHECK(reconcile());
    BOOST_CHECK(state.ledger == after_a);
    BOOST_CHECK(applied() == std::vector{a});
    BOOST_CHECK(!reconcile());
    chain = {a, c};
    tip = 102;
    BOOST_CHECK(reconcile());
    BOOST_CHECK(state.ledger == after_c);
    BOOST_CHECK(applied() == (std::vector{a, c}));

    // The chain reorganises onto b: c and a are taken back, b is entered.
    chain = {b};
    tip = 103;
    BOOST_CHECK(reconcile());
    BOOST_CHECK(state.ledger == after_b);
    BOOST_CHECK(applied() == std::vector{b});
    BOOST_CHECK_EQUAL(state.pending.size(), 2U);

    // And back: the ledger is again what a and c make it.
    chain = {a, c};
    BOOST_CHECK(reconcile());
    BOOST_CHECK(state.ledger == after_c);

    // Every pool block leaves the chain: nothing is owed.
    chain = {};
    BOOST_CHECK(reconcile());
    BOOST_CHECK(state.ledger.empty());
    BOOST_CHECK_EQUAL(state.pending.size(), 3U);

    // A lower block that joins after a higher one is entered below it.
    chain = {c};
    BOOST_CHECK(reconcile());
    chain = {a, c};
    BOOST_CHECK(reconcile());
    BOOST_CHECK(applied() == (std::vector{a, c}));
    BOOST_CHECK(state.ledger == after_c);

    // A block buried by POOL_LEDGER_REORG_DEPTH blocks is final: its record
    // goes, and what it did to the ledger stays.
    tip = 101 + lotus::v2::node::POOL_LEDGER_REORG_DEPTH;
    BOOST_CHECK(reconcile());
    BOOST_CHECK(applied() == std::vector{c});
    BOOST_CHECK(state.pending.empty());
    BOOST_CHECK(state.ledger == after_c);
    chain = {};
    BOOST_CHECK(reconcile());
    BOOST_CHECK(state.ledger == after_a);
}

BOOST_AUTO_TEST_CASE(ledger_file) {
    const fs::path path = m_args.GetDataDirBase() / "pool_ledger.dat";
    const CMessageHeader::MessageMagic magic{{0xde, 0xad, 0xbe, 0xef}};

    // No file is no ledger yet.
    BOOST_CHECK(!ReadPoolLedger(path, magic));

    PoolLedgerState state;
    state.ledger = {{Payee(1), {Atoms(123'456'789), 7}},
                    {Payee(2), {Atoms(-123'456'789), 9}}};
    PoolLedger scratch = state.ledger;
    const auto settlement = PoolBlock(scratch, {{Payee(3), 1}}, 5000, 217, 546, 10);
    state.applied = {{BlockHash{uint256S("aa")}, 9, settlement,
                      {{Payee(1), true, {Atoms(5), 3}}, {Payee(3), false, {}}}}};
    state.pending = {{BlockHash{uint256S("bb")}, 10, settlement, {}}};
    const auto same = [](const PoolLedgerState &x, const PoolLedgerState &y) {
        const auto records = [](const std::vector<PoolBlockRecord> &v,
                                const std::vector<PoolBlockRecord> &w) {
            if (v.size() != w.size()) return false;
            for (size_t i = 0; i < v.size(); ++i) {
                if (v[i].hash != w[i].hash || v[i].height != w[i].height ||
                    v[i].settlement != w[i].settlement ||
                    v[i].undo.size() != w[i].undo.size()) {
                    return false;
                }
                for (size_t j = 0; j < v[i].undo.size(); ++j) {
                    const auto &p = v[i].undo[j], &q = w[i].undo[j];
                    if (p.payee != q.payee || p.existed != q.existed ||
                        !(p.before == q.before)) {
                        return false;
                    }
                }
            }
            return true;
        };
        return x.ledger == y.ledger && records(x.applied, y.applied) &&
               records(x.pending, y.pending);
    };

    // What is written is what is read, and writing leaves nothing else.
    BOOST_REQUIRE(WritePoolLedger(path, magic, state));
    BOOST_CHECK(same(*ReadPoolLedger(path, magic), state));
    BOOST_REQUIRE(WritePoolLedger(path, magic, PoolLedgerState{}));
    BOOST_CHECK(same(*ReadPoolLedger(path, magic), PoolLedgerState{}));
    BOOST_REQUIRE(WritePoolLedger(path, magic, state));
    size_t files = 0;
    for (const auto &entry : fs::directory_iterator(path.parent_path())) {
        files += fs::PathToString(entry.path().filename()).starts_with("pool_ledger");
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
            ReadPoolLedger(path, magic);
        } catch (const std::runtime_error &e) {
            const std::string message = e.what();
            return message.find("Cannot use the pool ledger") != std::string::npos &&
                   message.find(why) != std::string::npos;
        }
        return false;
    };
    const std::string good = bytes();

    // Another network's file.
    BOOST_CHECK_EXCEPTION(
        ReadPoolLedger(path, CMessageHeader::MessageMagic{{1, 2, 3, 4}}),
        std::runtime_error, [](const std::runtime_error &e) {
            return std::string{e.what()}.find("another network") != std::string::npos;
        });

    // Another version of the file, otherwise well formed.
    {
        AutoFile file{fsbridge::fopen(path, "wb")};
        HashedSourceWriter hasher{file};
        hasher << magic << uint32_t{lotus::v2::node::POOL_LEDGER_FILE_VERSION + 1}
               << state;
        file << hasher.GetHash();
    }
    BOOST_CHECK(refused("version 2 and this node reads version 1"));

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

    // A pool does not start on a ledger it cannot use, and leaves it be.
    ArgsManager args;
    node::MiningPoolManager pool;
    BOOST_CHECK_EXCEPTION(
        pool.Configure(args, GetConfig(), path), std::runtime_error,
        [](const std::runtime_error &e) {
            return std::string{e.what()}.find("Cannot use the pool ledger") !=
                   std::string::npos;
        });
    BOOST_CHECK(bytes() == damaged);
}

BOOST_AUTO_TEST_SUITE_END()
