// Copyright (c) 2024 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <seeder/db.h>

#include <array>

#include <boost/test/unit_test.hpp>

static CNetAddr ResolveIP(const std::string &ip) {
    return LookupHost(ip, false).value_or(CNetAddr{});
}

static SeederAddrInfo
BuildSeederAddrInfo(const CService &ip, bool good,
                    uint64_t services = NODE_NETWORK,
                    int clientVersion = MIN_PEER_PROTO_VERSION,
                    bool checkpointVerified = true) {
    SeederAddrInfo info{};
    DataStream info_stream{};

    uint8_t version{5};

    // tried must be 1 if we want the deserialization to not abort.
    uint8_t tried{1};

    // The following values don't matter, some will be updated via
    // SeederAddrInfo::Update()
    int64_t lastTry{0};
    int64_t ourLastTry{0};
    int64_t ignoreTill{0};

    CAddrStat stat2H;
    CAddrStat stat8H;
    CAddrStat stat1D;
    CAddrStat stat1W;
    CAddrStat stat1M;
    int total{0};
    int success{0};
    std::string clientSubVersion{};
    int blocks{0};
    int64_t ourLastSuccess{0};

    info_stream << version << WithParams(CAddress::V1_DISK, ip) << services
                << lastTry << tried << ourLastTry << ignoreTill << stat2H
                << stat8H << stat1D << stat1W << stat1M << total << success
                << clientVersion << clientSubVersion << blocks << ourLastSuccess
                << checkpointVerified;

    info_stream >> WithParams(CAddress::V1_DISK, info);
    info.Update(good);
    return info;
}

BOOST_AUTO_TEST_SUITE(db_tests)

BOOST_AUTO_TEST_CASE(seederaddrinfo_test) {
    CService ip{ResolveIP("8.8.8.8"), uint16_t{1337}};

    // Any arbitrary port is OK
    auto info = BuildSeederAddrInfo(ip, /*good=*/true);
    BOOST_CHECK(info.IsReliable());
    BOOST_CHECK(info.GetReliabilityStatus() == ReliabilityStatus::OK);

    info = BuildSeederAddrInfo(CService{CNetAddr{}, uint16_t{1337}},
                               /*good=*/false);
    BOOST_CHECK(!info.IsReliable());
    BOOST_CHECK(info.GetReliabilityStatus() == ReliabilityStatus::NOT_ROUTABLE);

    // Check the effect of successive failure/success
    info = BuildSeederAddrInfo(ip, /*good=*/false);
    BOOST_CHECK(!info.IsReliable());
    BOOST_CHECK(info.GetReliabilityStatus() == ReliabilityStatus::BAD_UPTIME);
    info.Update(/*good=*/true);
    BOOST_CHECK(info.IsReliable());
    BOOST_CHECK(info.GetReliabilityStatus() == ReliabilityStatus::OK);
    // TODO: complete this test with more elaborate reliability scenarii

    // A node without the NODE_NETWORK service is considered unreliable
    info = BuildSeederAddrInfo(ip, /*good=*/true, /*services=*/0);
    BOOST_CHECK(!info.IsReliable());
    BOOST_CHECK(info.GetReliabilityStatus() ==
                ReliabilityStatus::NOT_NODE_NETWORK);

    // A node with clientVersion < MIN_PEER_PROTO_VERSION is considered
    // unreliable
    info = BuildSeederAddrInfo(ip, /*good=*/true, /*services=*/NODE_NETWORK,
                               /*clientVersion=*/MIN_PEER_PROTO_VERSION - 1);
    BOOST_CHECK(!info.IsReliable());
    BOOST_CHECK(info.GetReliabilityStatus() ==
                ReliabilityStatus::NOT_REQUIRED_VERSION);

    // The checkpoint must be verified
    info = BuildSeederAddrInfo(ip, /*good=*/true, /*services=*/NODE_NETWORK,
                               /*clientVersion=*/MIN_PEER_PROTO_VERSION,
                               /*checkpointVerified=*/false);
    BOOST_CHECK(!info.IsReliable());
    BOOST_CHECK(info.GetReliabilityStatus() ==
                ReliabilityStatus::UNVERIFIED_CHECKPOINT);
}

BOOST_AUTO_TEST_CASE(dns_returns_verified_default_port_peers) {
    SelectParams(ChainType::REGTEST);
    const uint16_t port = Params().GetDefaultPort();
    const CService address{ResolveIP("8.8.8.8"), port};
    const CService custom_port{ResolveIP("1.1.1.1"),
                               static_cast<uint16_t>(port + 1)};
    const CService private_address{ResolveIP("127.0.0.1"), port};
    CAddrDb db;
    for (const auto &endpoint : {address, custom_port, private_address}) {
        db.Add(CAddress(endpoint, NODE_NETWORK), /*fForce=*/true);
    }
    std::set<CNetAddr> answer;
    std::array<bool, NET_MAX> nets{};
    nets[NET_IPV4] = true;
    db.GetIPs(answer, NODE_NETWORK, 8, nets.data());
    BOOST_CHECK(answer.empty());

    std::vector<CServiceResult> results;
    db.GetMany(results, 3);
    BOOST_REQUIRE_EQUAL(results.size(), 3);
    for (auto &result : results) {
        result.fGood = true;
        result.nClientV = MIN_PEER_PROTO_VERSION;
        result.services = NODE_NETWORK;
        result.checkpointVerified = true;
    }
    db.ResultMany(results);
    db.GetIPs(answer, NODE_NETWORK, 8, nets.data());
    BOOST_REQUIRE_EQUAL(answer.size(), 1);
    BOOST_CHECK(*answer.begin() == static_cast<const CNetAddr &>(address));

    constexpr auto bloom_service = ServiceFlags(NODE_NETWORK | NODE_BLOOM);
    db.Add(CAddress(address, bloom_service));
    answer.clear();
    db.GetIPs(answer, bloom_service, 8, nets.data());
    BOOST_CHECK(answer.empty());
}

BOOST_AUTO_TEST_SUITE_END()
