// Copyright (c) 2012-2019 The Bitcoin Core developers
// Copyright (c) 2017-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <net.h>

#include <addrman.h>
#include <blockencodings.h>
#include <arith_uint256.h>
#include <avalanche/avalanche.h>
#include <avalanche/processor.h>
#include <avalanche/statistics.h>
#include <chainparams.h>
#include <clientversion.h>
#include <compat/compat.h>
#include <config.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <init.h>
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/header.h>
#include <lotus_v2/sparse_state.h>
#include <net/v2_protocol_handler.h>
#include <policy/policy.h>
#include <net_block_message_cache.h>
#include <net_processing.h>
#include <net_websocket.h>
#include <net_websocket_bridge.h>
#include <net_websocket_codec.h>
#include <net_websocket_dialer.h>
#include <net_zstd_dict.h>
#include <netaddress.h>
#include <netbase.h>
#include <netmessagemaker.h>
#include <node/protocol_version.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <test/util/validation.h>
#include <threadsafety.h>
#include <timedata.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <util/translation.h> // for bilingual_str

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <ios>
#include <memory>
#include <string>

using namespace std::literals;
using util::ToString;

static CNetAddr ip(uint32_t ip) {
    struct in_addr s;
    s.s_addr = ip;
    return CNetAddr(s);
}

namespace {
struct CConnmanTest : public CConnman {
    using CConnman::CConnman;
    using CConnman::ConnectNode;

    Mutex cs;
    size_t outboundFullRelayCount GUARDED_BY(cs);
    size_t avalancheOutboundsCount GUARDED_BY(cs);

    std::condition_variable cvar;

    NodeId nodeid = 0;

    ~CConnmanTest() { ClearNodes(); }

    void AddNode(ConnectionType type) {
        CAddress addr(CService(ip(FastRandomContext().rand<uint32_t>()),
                               Params().GetDefaultPort()),
                      NODE_NONE);

        return AddNode(addr, type);
    }

    void AddNode(const CAddress &addr, ConnectionType type) {
        CNode *pnode = new CNode(nodeid++, /*sock=*/nullptr, addr,
                                 CalculateKeyedNetGroup(addr),
                                 /* nLocalHostNonceIn */ 0,
                                 /* nLocalExtraEntropyIn */ 0, addr,
                                 /* pszDest */ "", type,
                                 /* inbound_onion */ false);

        LOCK(m_nodes_mutex);
        m_nodes.push_back(pnode);
        pnode->fSuccessfullyConnected = true;
    }

    void ClearNodes() {
        LOCK(m_nodes_mutex);
        for (CNode *node : m_nodes) {
            delete node;
        }
        m_nodes.clear();
    }

    void SetMaxOutbounds(int maxFullRelayOutbounds, int maxAvalancheOutbounds) {
        Options options;
        options.nMaxConnections = DEFAULT_MAX_PEER_CONNECTIONS;
        options.m_max_outbound_full_relay = maxFullRelayOutbounds;
        options.m_max_avalanche_outbound = maxAvalancheOutbounds;
        Init(options);
    };

    void Init(const Options &connOptions) {
        CConnman::Init(connOptions);

        if (semOutbound == nullptr) {
            // initialize semaphore
            semOutbound = std::make_unique<CSemaphore>(
                std::min(m_max_outbound, nMaxConnections));
        }
        if (semAddnode == nullptr) {
            // initialize semaphore
            semAddnode = std::make_unique<CSemaphore>(nMaxAddnode);
        }
    }

    CNode *GetNode(size_t index = 0) EXCLUSIVE_LOCKS_REQUIRED(!m_nodes_mutex) {
        LOCK(m_nodes_mutex);
        assert(index < m_nodes.size());
        return m_nodes[index];
    }

    bool TestInactivityCheck(const CNode &node) const {
        return InactivityCheck(node, NodeClock::now());
    }

    void openNetworkConnection(const CAddress &addrConnect,
                               ConnectionType connType)
        EXCLUSIVE_LOCKS_REQUIRED(!cs) {
        bool newConnection = !AlreadyConnectedToAddress(addrConnect);
        addrman.Attempt(addrConnect, true);

        if (newConnection) {
            {
                LOCK(cs);

                if (connType == ConnectionType::AVALANCHE_OUTBOUND) {
                    avalancheOutboundsCount++;
                }
                if (connType == ConnectionType::OUTBOUND_FULL_RELAY) {
                    outboundFullRelayCount++;
                }
            }

            AddNode(addrConnect, connType);
            BOOST_CHECK(AlreadyConnectedToAddress(addrConnect));
            addrman.Connected(addrConnect);
        }

        cvar.notify_all();
    }

    struct TestAddresses {
        uint32_t group;
        uint32_t services;
        size_t quantity;
    };

    bool checkContiguousAddressesConnection(
        const std::vector<TestAddresses> &testAddresses,
        size_t expectedOutboundFullRelayCount,
        size_t expectedAvalancheOutboundsCount) EXCLUSIVE_LOCKS_REQUIRED(!cs) {
        {
            LOCK(cs);

            // Reset
            outboundFullRelayCount = 0;
            avalancheOutboundsCount = 0;
        }

        ClearNodes();

        struct IpGen {
            uint32_t baseIp;
            uint32_t offset;
        };
        std::vector<IpGen> ipGroups{
            {0x00010101, 1}, {0x00010164, 1}, {0x000101c8, 1}, {0x00010201, 1},
            {0x00010264, 1}, {0x000102c8, 1}, {0x00010301, 1}, {0x00010364, 1},
            {0x000103c8, 1}, {0x00010401, 1}, {0x00010464, 1}, {0x000104c8, 1}};

        {
            // Make sure we produce addresses in different groups as expected
            std::set<std::vector<uint8_t>> groups;
            for (auto &[baseIp, _] : ipGroups) {
                for (uint32_t j = 0; j < 255; j++) {
                    CNetAddr addr = ip(baseIp + (j << 24));
                    groups.insert(addr.GetGroup({}));
                }
            }
            BOOST_CHECK_EQUAL(groups.size(), ipGroups.size());
        }

        // Generate contiguous addresses
        auto getAddrGroup = [&](size_t group, uint64_t services) {
            CNetAddr addr =
                ip(ipGroups[group].baseIp + (ipGroups[group].offset++ << 24));
            return CAddress(CService(addr, Params().GetDefaultPort()),
                            ServiceFlags(services));
        };

        size_t addressCount = 0;
        for (const TestAddresses &addresses : testAddresses) {
            assert(addresses.group < ipGroups.size());

            addressCount += addresses.quantity;
            do {
                addrman.Add({getAddrGroup(addresses.group,
                                          ServiceFlags(addresses.services))},
                            CNetAddr());
            } while (addrman.size() < addressCount);
        }

        interruptNet.reset();
        std::vector<std::string> empty;
        threadOpenConnections = std::thread(
            &CConnman::ThreadOpenConnections, this, empty,
            std::bind(&CConnmanTest::openNetworkConnection, this,
                      std::placeholders::_1, std::placeholders::_2));

        Mutex mutex;
        WAIT_LOCK(mutex, lock);
        bool ret = cvar.wait_for(lock, 60s, [&]() {
            LOCK(cs);
            return outboundFullRelayCount == expectedOutboundFullRelayCount &&
                   avalancheOutboundsCount == expectedAvalancheOutboundsCount;
        });

        interruptNet();
        if (threadOpenConnections.joinable()) {
            threadOpenConnections.join();
        }

        // Check each non avalanche outbound node belongs to a different group
        std::set<std::vector<uint8_t>> groups;
        ForEachNode([&](const CNode *pnode) {
            if (!pnode->IsAvalancheOutboundConnection()) {
                groups.insert(pnode->addr.GetGroup({}));
            }
        });
        BOOST_CHECK_EQUAL(groups.size(), expectedOutboundFullRelayCount);

        return ret;
    }

    bool AlreadyConnectedToAddress(const CAddress &addr) {
        return CConnman::AlreadyConnectedToAddress(addr);
    }
};
} // namespace

class NetTestConfig : public DummyConfig {};

// Use TestingSetup or a daughter class so that m_node.addrman is non-null
BOOST_FIXTURE_TEST_SUITE(net_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(webtransport_discovery_does_not_open_raw_tcp) {
    const auto old_socket_factory{CreateSock};
    const auto old_dialer{GetWebTransportDialer()};
    const bool old_ipv4{IsReachable(NET_IPV4)};
    struct Restore {
        std::function<void()> fn;
        ~Restore() { fn(); }
    } restore{[&] {
        CreateSock = old_socket_factory;
        SetWebTransportDialer(old_dialer);
        SetReachable(NET_IPV4, old_ipv4);
    }};
    SetReachable(NET_IPV4, true);
    unsigned udp_attempts{0}, tcp_attempts{0};
    // No real network I/O: intercept the UDP dialer and the TCP socket
    // factory. Lotus v2 does not open a raw TCP socket after UDP fails.
    CreateSock = [&](int, int type, int) -> std::unique_ptr<Sock> {
        BOOST_CHECK_EQUAL(type, SOCK_STREAM);
        ++tcp_attempts;
        return {};
    };
    SetWebTransportDialer([&](const CService &, const ParsedWebTransportURL &,
                              std::chrono::milliseconds timeout,
                              CThreadInterrupt &, WebTransportDialError &error)
                              -> std::optional<WebTransportDialResult> {
        BOOST_CHECK(timeout == WEBTRANSPORT_DISCOVERY_TIMEOUT);
        ++udp_attempts;
        error = WebTransportDialError::TIMEOUT;
        return std::nullopt;
    });
    CConnmanTest connman(m_node.chainman->GetConfig(), 0x1337, 0x1337,
                         *m_node.addrman);
    CConnman::Options options{};
    connman.Init(options);
    const CAddress addr{LookupNumeric("8.8.4.4", 443),
                        ServiceFlags(NODE_NETWORK | NODE_WEBTRANSPORT)};
    BOOST_CHECK(!connman.ConnectNode(addr, nullptr, false,
                                     ConnectionType::OUTBOUND_FULL_RELAY));
    BOOST_CHECK_EQUAL(udp_attempts, 1U);
    BOOST_CHECK_EQUAL(tcp_attempts, 0U);
    BOOST_CHECK_EQUAL(connman.WebTransportNegativeCacheSize(), 1U);
    BOOST_CHECK(!connman.ConnectNode(addr, nullptr, false,
                                     ConnectionType::OUTBOUND_FULL_RELAY));
    BOOST_CHECK_EQUAL(udp_attempts, 1U);
    BOOST_CHECK_EQUAL(tcp_attempts, 0U);
    options.m_wt_dial_policy = WebTransportDialPolicy::ONLY;
    connman.Init(options);
    BOOST_CHECK(!connman.ConnectNode(addr, nullptr, false,
                                     ConnectionType::OUTBOUND_FULL_RELAY));
    BOOST_CHECK_EQUAL(udp_attempts, 2U);
    BOOST_CHECK_EQUAL(tcp_attempts, 0U);
    options.m_wt_dial_policy = WebTransportDialPolicy::OFF;
    connman.Init(options);
    BOOST_CHECK(!connman.ConnectNode(addr, nullptr, false,
                                     ConnectionType::OUTBOUND_FULL_RELAY));
    BOOST_CHECK_EQUAL(udp_attempts, 2U);
    BOOST_CHECK_EQUAL(tcp_attempts, 0U);
}

// A name's addresses are tried in turn, within the time one dial may take, and
// -onlynet holds for each of them. (A proxy applies to every address and to
// names alike: p2p_webtransport_fallback.py checks that nothing is dialled.)
BOOST_AUTO_TEST_CASE(webtransport_tries_every_address_of_a_name) {
    const auto old_dns{g_dns_lookup};
    const auto old_dialer{GetWebTransportDialer()};
    const bool old_ipv4{IsReachable(NET_IPV4)};
    const bool old_ipv6{IsReachable(NET_IPV6)};
    struct Restore {
        std::function<void()> fn;
        ~Restore() { fn(); }
    } restore{[&] {
        g_dns_lookup = old_dns;
        SetWebTransportDialer(old_dialer);
        SetReachable(NET_IPV4, old_ipv4);
        SetReachable(NET_IPV6, old_ipv6);
    }};
    SetReachable(NET_IPV4, true);
    SetReachable(NET_IPV6, true);

    const CNetAddr v6{LookupHost("2001:4860:4860::8844", false).value()};
    const CNetAddr v4{LookupHost("8.8.4.4", false).value()};
    std::vector<CNetAddr> addresses{v6, v4};
    g_dns_lookup = [&](const std::string &, bool) { return addresses; };

    // A dialer that no address answers takes the time it is given.
    using Tried = std::vector<std::pair<CNetAddr, std::chrono::milliseconds>>;
    Tried tried;
    auto why{WebTransportDialError::TIMEOUT};
    SetWebTransportDialer([&](const CService &target,
                              const ParsedWebTransportURL &,
                              std::chrono::milliseconds timeout,
                              CThreadInterrupt &, WebTransportDialError &error)
                              -> std::optional<WebTransportDialResult> {
        tried.emplace_back(target, timeout);
        if (why == WebTransportDialError::TIMEOUT) {
            UninterruptibleSleep(timeout);
        }
        error = why;
        return std::nullopt;
    });

    CConnmanTest connman(m_node.chainman->GetConfig(), 0x1337, 0x1337,
                         *m_node.addrman);
    CConnman::Options options{};
    options.m_wt_dial_policy = WebTransportDialPolicy::ONLY;
    options.m_wt_dial_timeout = 400ms;
    options.m_wt_retry_after = 0s;
    connman.Init(options);
    CNetAddr domain;
    BOOST_REQUIRE(domain.SetWSSDomain("peer.example"));
    const CAddress peer{CService{domain, 443},
                        ServiceFlags(NODE_NETWORK | NODE_WEBTRANSPORT)};
    const auto dial = [&] {
        tried.clear();
        const auto start{SteadyClock::now()};
        BOOST_CHECK(!connman.ConnectNode(peer, nullptr, false,
                                         ConnectionType::OUTBOUND_FULL_RELAY));
        return SteadyClock::now() - start;
    };

    // One address has all the time. Two share it: the wait is no longer.
    addresses = {v6};
    BOOST_CHECK(dial() >= 400ms);
    BOOST_REQUIRE_EQUAL(tried.size(), 1U);
    BOOST_CHECK(tried[0] == (Tried::value_type{v6, 400ms}));
    addresses = {v6, v4};
    dial();
    BOOST_REQUIRE_EQUAL(tried.size(), 2U);
    BOOST_CHECK(tried[0] == (Tried::value_type{v6, 200ms}));
    BOOST_CHECK(tried[1].first == v4);
    BOOST_CHECK(tried[1].second <= 200ms);

    // An address refused at once leaves its time to the next.
    why = WebTransportDialError::REFUSED;
    dial();
    BOOST_REQUIRE_EQUAL(tried.size(), 2U);
    BOOST_CHECK(tried[1].second > 200ms);

    // Shutdown ends the dial, not only the address.
    why = WebTransportDialError::INTERRUPTED;
    dial();
    BOOST_CHECK_EQUAL(tried.size(), 1U);
    why = WebTransportDialError::REFUSED;

    // -onlynet: an address outside it is not tried, wherever it stands.
    SetReachable(NET_IPV4, false);
    dial();
    BOOST_REQUIRE_EQUAL(tried.size(), 1U);
    BOOST_CHECK(tried[0].first == v6);
    addresses = {v4, v6};
    dial();
    BOOST_REQUIRE_EQUAL(tried.size(), 1U);
    BOOST_CHECK(tried[0].first == v6);
    SetReachable(NET_IPV4, true);
}

BOOST_AUTO_TEST_CASE(cnode_listen_port) {
    // test default
    uint16_t port{GetListenPort()};
    BOOST_CHECK(port == Params().GetDefaultPort());
    // test set port
    uint16_t altPort = 12345;
    BOOST_CHECK(gArgs.SoftSetArg("-port", ToString(altPort)));
    port = GetListenPort();
    BOOST_CHECK(port == altPort);
}

BOOST_AUTO_TEST_CASE(cnode_simple_test) {
    NodeId id = 0;

    in_addr ipv4Addr;
    ipv4Addr.s_addr = 0xa0b0c001;

    CAddress addr = CAddress(CService(ipv4Addr, 7777), NODE_NETWORK);
    std::string pszDest;

    auto pnode1 =
        std::make_unique<CNode>(id++, /*sock=*/nullptr, addr,
                                /* nKeyedNetGroupIn = */ 0,
                                /* nLocalHostNonceIn = */ 0,
                                /* nLocalExtraEntropyIn */ 0, CAddress(),
                                pszDest, ConnectionType::OUTBOUND_FULL_RELAY,
                                /* inbound_onion = */ false);
    BOOST_CHECK(pnode1->IsFullOutboundConn() == true);
    BOOST_CHECK(pnode1->IsManualConn() == false);
    BOOST_CHECK(pnode1->IsBlockOnlyConn() == false);
    BOOST_CHECK(pnode1->IsFeelerConn() == false);
    BOOST_CHECK(pnode1->IsAddrFetchConn() == false);
    BOOST_CHECK(pnode1->IsInboundConn() == false);
    BOOST_CHECK(pnode1->m_inbound_onion == false);
    BOOST_CHECK_EQUAL(pnode1->ConnectedThroughNetwork(), Network::NET_IPV4);

    auto pnode2 = std::make_unique<CNode>(id++, /*sock=*/nullptr, addr, 1, 1, 1,
                                          CAddress(), pszDest,
                                          ConnectionType::INBOUND, false);
    BOOST_CHECK(pnode2->IsFullOutboundConn() == false);
    BOOST_CHECK(pnode2->IsManualConn() == false);
    BOOST_CHECK(pnode2->IsBlockOnlyConn() == false);
    BOOST_CHECK(pnode2->IsFeelerConn() == false);
    BOOST_CHECK(pnode2->IsAddrFetchConn() == false);
    BOOST_CHECK(pnode2->IsInboundConn() == true);
    BOOST_CHECK(pnode2->m_inbound_onion == false);
    BOOST_CHECK_EQUAL(pnode2->ConnectedThroughNetwork(), Network::NET_IPV4);

    auto pnode3 = std::make_unique<CNode>(
        id++, /*sock=*/nullptr, addr, 0, 0, 0, CAddress(), pszDest,
        ConnectionType::OUTBOUND_FULL_RELAY, false);
    BOOST_CHECK(pnode3->IsFullOutboundConn() == true);
    BOOST_CHECK(pnode3->IsManualConn() == false);
    BOOST_CHECK(pnode3->IsBlockOnlyConn() == false);
    BOOST_CHECK(pnode3->IsFeelerConn() == false);
    BOOST_CHECK(pnode3->IsAddrFetchConn() == false);
    BOOST_CHECK(pnode3->IsInboundConn() == false);
    BOOST_CHECK(pnode3->m_inbound_onion == false);
    BOOST_CHECK_EQUAL(pnode3->ConnectedThroughNetwork(), Network::NET_IPV4);

    auto pnode4 = std::make_unique<CNode>(id++, /*sock=*/nullptr, addr, 1, 1, 1,
                                          CAddress(), pszDest,
                                          ConnectionType::INBOUND, true);
    BOOST_CHECK(pnode4->IsFullOutboundConn() == false);
    BOOST_CHECK(pnode4->IsManualConn() == false);
    BOOST_CHECK(pnode4->IsBlockOnlyConn() == false);
    BOOST_CHECK(pnode4->IsFeelerConn() == false);
    BOOST_CHECK(pnode4->IsAddrFetchConn() == false);
    BOOST_CHECK(pnode4->IsInboundConn() == true);
    BOOST_CHECK(pnode4->m_inbound_onion == true);
    BOOST_CHECK_EQUAL(pnode4->ConnectedThroughNetwork(), Network::NET_ONION);
}

BOOST_AUTO_TEST_CASE(test_userAgent) {
    NetTestConfig config;

    const std::string uacomment = "A very nice comment";
    gArgs.ForceSetMultiArg("-uacomment", {uacomment});

    const std::string versionMessage =
        "/Lotus:" + ToString(CLIENT_VERSION_MAJOR) + "." +
        ToString(CLIENT_VERSION_MINOR) + "." +
        ToString(CLIENT_VERSION_REVISION) + "(" + uacomment + ")/";

    BOOST_CHECK_EQUAL(userAgent(config), versionMessage);
}

BOOST_AUTO_TEST_CASE(LimitedAndReachable_Network) {
    BOOST_CHECK(IsReachable(NET_IPV4));
    BOOST_CHECK(IsReachable(NET_IPV6));
    BOOST_CHECK(IsReachable(NET_ONION));
    BOOST_CHECK(IsReachable(NET_I2P));
    BOOST_CHECK(IsReachable(NET_CJDNS));

    SetReachable(NET_IPV4, false);
    SetReachable(NET_IPV6, false);
    SetReachable(NET_ONION, false);
    SetReachable(NET_I2P, false);
    SetReachable(NET_CJDNS, false);

    BOOST_CHECK(!IsReachable(NET_IPV4));
    BOOST_CHECK(!IsReachable(NET_IPV6));
    BOOST_CHECK(!IsReachable(NET_ONION));
    BOOST_CHECK(!IsReachable(NET_I2P));
    BOOST_CHECK(!IsReachable(NET_CJDNS));

    SetReachable(NET_IPV4, true);
    SetReachable(NET_IPV6, true);
    SetReachable(NET_ONION, true);
    SetReachable(NET_I2P, true);
    SetReachable(NET_CJDNS, true);

    BOOST_CHECK(IsReachable(NET_IPV4));
    BOOST_CHECK(IsReachable(NET_IPV6));
    BOOST_CHECK(IsReachable(NET_ONION));
    BOOST_CHECK(IsReachable(NET_I2P));
    BOOST_CHECK(IsReachable(NET_CJDNS));
}

BOOST_AUTO_TEST_CASE(LimitedAndReachable_NetworkCaseUnroutableAndInternal) {
    BOOST_CHECK(IsReachable(NET_UNROUTABLE));
    BOOST_CHECK(IsReachable(NET_INTERNAL));

    SetReachable(NET_UNROUTABLE, false);
    SetReachable(NET_INTERNAL, false);

    // Ignored for both networks
    BOOST_CHECK(IsReachable(NET_UNROUTABLE));
    BOOST_CHECK(IsReachable(NET_INTERNAL));
}

CNetAddr UtilBuildAddress(uint8_t p1, uint8_t p2, uint8_t p3, uint8_t p4) {
    uint8_t ip[] = {p1, p2, p3, p4};

    struct sockaddr_in sa;
    // initialize the memory block
    memset(&sa, 0, sizeof(sockaddr_in));
    memcpy(&(sa.sin_addr), &ip, sizeof(ip));
    return CNetAddr(sa.sin_addr);
}

BOOST_AUTO_TEST_CASE(LimitedAndReachable_CNetAddr) {
    // 1.1.1.1
    CNetAddr addr = UtilBuildAddress(0x001, 0x001, 0x001, 0x001);

    SetReachable(NET_IPV4, true);
    BOOST_CHECK(IsReachable(addr));

    SetReachable(NET_IPV4, false);
    BOOST_CHECK(!IsReachable(addr));

    // have to reset this, because this is stateful.
    SetReachable(NET_IPV4, true);
}

BOOST_AUTO_TEST_CASE(LocalAddress_BasicLifecycle) {
    // Lotus V2 leaves plain P2P off. This case still checks that a plain
    // address can be learned and removed while that switch is on.
    const bool old_plain{g_listen_plain_p2p};
    g_listen_plain_p2p = true;
    struct RestorePlain {
        bool old;
        ~RestorePlain() { g_listen_plain_p2p = old; }
    } restore_plain{old_plain};

    // 2.1.1.1:1000
    CService addr =
        CService(UtilBuildAddress(0x002, 0x001, 0x001, 0x001), 1000);

    SetReachable(NET_IPV4, true);

    BOOST_CHECK(!IsLocal(addr));
    BOOST_CHECK(AddLocal(addr, 1000));
    BOOST_CHECK(IsLocal(addr));

    RemoveLocal(addr);
    BOOST_CHECK(!IsLocal(addr));
}

BOOST_AUTO_TEST_CASE(cnetaddr_basic) {
    CNetAddr addr;

    // IPv4, INADDR_ANY
    addr = LookupHost("0.0.0.0", false).value();
    BOOST_REQUIRE(!addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv4());

    BOOST_CHECK(addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "0.0.0.0");

    // IPv4, INADDR_NONE
    addr = LookupHost("255.255.255.255", false).value();
    BOOST_REQUIRE(!addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv4());

    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "255.255.255.255");

    // IPv4, casual
    addr = LookupHost("12.34.56.78", false).value();
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv4());

    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "12.34.56.78");

    // IPv6, in6addr_any
    addr = LookupHost("::", false).value();
    BOOST_REQUIRE(!addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv6());

    BOOST_CHECK(addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "::");

    // IPv6, casual
    addr = LookupHost("1122:3344:5566:7788:9900:aabb:ccdd:eeff", false).value();
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv6());

    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(),
                      "1122:3344:5566:7788:9900:aabb:ccdd:eeff");

    // IPv6, scoped/link-local. See https://tools.ietf.org/html/rfc4007
    // We support non-negative decimal integers (uint32_t) as zone id indices.
    // Normal link-local scoped address functionality is to append "%" plus the
    // zone id, for example, given a link-local address of "fe80::1" and a zone
    // id of "32", return the address as "fe80::1%32".
    const std::string link_local{"fe80::1"};
    const std::string scoped_addr{link_local + "%32"};
    addr = LookupHost(scoped_addr, false).value();
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv6());
    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), scoped_addr);

    // Test that the delimiter "%" and default zone id of 0 can be omitted for
    // the default scope.
    addr = LookupHost(link_local + "%0", false).value();
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv6());
    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), link_local);

    // TORv2
    BOOST_REQUIRE(addr.SetSpecial("6hzph5hv6337r6p2.onion"));
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsTor());

    BOOST_CHECK(!addr.IsI2P());
    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "6hzph5hv6337r6p2.onion");

    // TORv3
    const char *torv3_addr =
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
    BOOST_REQUIRE(addr.SetSpecial(torv3_addr));
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsTor());

    BOOST_CHECK(!addr.IsI2P());
    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(!addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), torv3_addr);

    // TORv3, broken, with wrong checksum
    BOOST_CHECK(!addr.SetSpecial(
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscsad.onion"));

    // TORv3, broken, with wrong version
    BOOST_CHECK(!addr.SetSpecial(
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscrye.onion"));

    // TORv3, malicious
    BOOST_CHECK(!addr.SetSpecial(std::string{
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd\0wtf.onion",
        66}));

    // TOR, bogus length
    BOOST_CHECK(!addr.SetSpecial(std::string{"mfrggzak.onion"}));

    // TOR, invalid base32
    BOOST_CHECK(!addr.SetSpecial(std::string{"mf*g zak.onion"}));

    // I2P
    const char *i2p_addr =
        "UDHDrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.I2P";
    BOOST_REQUIRE(addr.SetSpecial(i2p_addr));
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsI2P());

    BOOST_CHECK(!addr.IsTor());
    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(!addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), ToLower(i2p_addr));

    // I2P, correct length, but decodes to less than the expected number of
    // bytes.
    BOOST_CHECK(!addr.SetSpecial(
        "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jn=.b32.i2p"));

    // I2P, extra unnecessary padding
    BOOST_CHECK(!addr.SetSpecial(
        "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna=.b32.i2p"));

    // I2P, malicious
    BOOST_CHECK(!addr.SetSpecial(
        "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v\0wtf.b32.i2p"s));

    // I2P, valid but unsupported (56 Base32 characters)
    // See "Encrypted LS with Base 32 Addresses" in
    // https://geti2p.net/spec/encryptedleaseset.txt
    BOOST_CHECK(!addr.SetSpecial(
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscsad.b32.i2p"));

    // I2P, invalid base32
    BOOST_CHECK(!addr.SetSpecial(std::string{"tp*szydbh4dp.b32.i2p"}));

    // Internal
    addr.SetInternal("esffpp");
    // "internal" is considered invalid
    BOOST_REQUIRE(!addr.IsValid());
    BOOST_REQUIRE(addr.IsInternal());

    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "esffpvrt3wpeaygy.internal");

    // Totally bogus
    BOOST_CHECK(!addr.SetSpecial("totally bogus"));
}

BOOST_AUTO_TEST_CASE(cnetaddr_serialize_v1) {
    CNetAddr addr;
    DataStream s{};
    const auto ser_params{CAddress::V1_NETWORK};

    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "00000000000000000000000000000000");
    s.clear();

    addr = LookupHost("1.2.3.4", false).value();
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "00000000000000000000ffff01020304");
    s.clear();

    addr = LookupHost("1a1b:2a2b:3a3b:4a4b:5a5b:6a6b:7a7b:8a8b", false).value();
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "1a1b2a2b3a3b4a4b5a5b6a6b7a7b8a8b");
    s.clear();

    BOOST_REQUIRE(addr.SetSpecial("6hzph5hv6337r6p2.onion"));
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "fd87d87eeb43f1f2f3f4f5f6f7f8f9fa");
    s.clear();

    BOOST_REQUIRE(addr.SetSpecial(
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"));
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "00000000000000000000000000000000");
    s.clear();

    addr.SetInternal("a");
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "fd6b88c08724ca978112ca1bbdcafac2");
    s.clear();
}

BOOST_AUTO_TEST_CASE(cnetaddr_serialize_v2) {
    CNetAddr addr;
    DataStream s{};
    const auto ser_params{CAddress::V2_NETWORK};

    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "021000000000000000000000000000000000");
    s.clear();

    addr = LookupHost("1.2.3.4", false).value();
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "010401020304");
    s.clear();

    addr = LookupHost("1a1b:2a2b:3a3b:4a4b:5a5b:6a6b:7a7b:8a8b", false).value();
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "02101a1b2a2b3a3b4a4b5a5b6a6b7a7b8a8b");
    s.clear();

    BOOST_REQUIRE(addr.SetSpecial("6hzph5hv6337r6p2.onion"));
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "030af1f2f3f4f5f6f7f8f9fa");
    s.clear();

    BOOST_REQUIRE(addr.SetSpecial(
        "kpgvmscirrdqpekbqjsvw5teanhatztpp2gl6eee4zkowvwfxwenqaid.onion"));
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(
        HexStr(s),
        "042053cd5648488c4707914182655b7664034e09e66f7e8cbf1084e654eb56c5bd88");
    s.clear();

    BOOST_REQUIRE(addr.SetInternal("a"));
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "0210fd6b88c08724ca978112ca1bbdcafac2");
    s.clear();
}

BOOST_AUTO_TEST_CASE(cnetaddr_unserialize_v2) {
    CNetAddr addr;
    DataStream s{};
    const auto ser_params{CAddress::V2_NETWORK};

    // Valid IPv4.
    s << Span{ParseHex("01"          // network type (IPv4)
                       "04"          // address length
                       "01020304")}; // address
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsIPv4());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "1.2.3.4");
    BOOST_REQUIRE(s.empty());

    // Invalid IPv4, valid length but address itself is shorter.
    s << Span{ParseHex("01"      // network type (IPv4)
                       "04"      // address length
                       "0102")}; // address
    BOOST_CHECK_EXCEPTION(s >> WithParams(ser_params, addr),
                          std::ios_base::failure, HasReason("end of data"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Invalid IPv4, with bogus length.
    s << Span{ParseHex("01"          // network type (IPv4)
                       "05"          // address length
                       "01020304")}; // address

    BOOST_CHECK_EXCEPTION(
        s >> WithParams(ser_params, addr), std::ios_base::failure,
        HasReason("BIP155 IPv4 address with length 5 (should be 4)"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Invalid IPv4, with extreme length.
    s << Span{ParseHex("01"          // network type (IPv4)
                       "fd0102"      // address length (513 as CompactSize)
                       "01020304")}; // address
    BOOST_CHECK_EXCEPTION(s >> WithParams(ser_params, addr),
                          std::ios_base::failure,
                          HasReason("Address too long: 513 > 512"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Valid IPv6.
    s << Span{ParseHex("02" // network type (IPv6)
                       "10" // address length
                       "0102030405060708090a0b0c0d0e0f10")}; // address
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsIPv6());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "102:304:506:708:90a:b0c:d0e:f10");
    BOOST_REQUIRE(s.empty());

    // Valid IPv6, contains embedded "internal".
    s << Span{
        ParseHex("02"                                  // network type (IPv6)
                 "10"                                  // address length
                 "fd6b88c08724ca978112ca1bbdcafac2")}; // address: 0xfd +
                                                       // sha256("bitcoin")[0:5]
                                                       // + sha256(name)[0:10]
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsInternal());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "zklycewkdo64v6wc.internal");
    BOOST_REQUIRE(s.empty());

    // Invalid IPv6, with bogus length.
    s << Span{ParseHex("02"    // network type (IPv6)
                       "04"    // address length
                       "00")}; // address
    BOOST_CHECK_EXCEPTION(
        s >> WithParams(ser_params, addr), std::ios_base::failure,
        HasReason("BIP155 IPv6 address with length 4 (should be 16)"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Invalid IPv6, contains embedded IPv4.
    s << Span{ParseHex("02" // network type (IPv6)
                       "10" // address length
                       "00000000000000000000ffff01020304")}; // address
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(!addr.IsValid());
    BOOST_REQUIRE(s.empty());

    // Invalid IPv6, contains embedded TORv2.
    s << Span{ParseHex("02" // network type (IPv6)
                       "10" // address length
                       "fd87d87eeb430102030405060708090a")}; // address
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(!addr.IsValid());
    BOOST_REQUIRE(s.empty());

    // Valid TORv2.
    s << Span{ParseHex("03"                      // network type (TORv2)
                       "0a"                      // address length
                       "f1f2f3f4f5f6f7f8f9fa")}; // address
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsTor());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "6hzph5hv6337r6p2.onion");
    BOOST_REQUIRE(s.empty());

    // Invalid TORv2, with bogus length.
    s << Span{ParseHex("03"    // network type (TORv2)
                       "07"    // address length
                       "00")}; // address
    BOOST_CHECK_EXCEPTION(
        s >> WithParams(ser_params, addr), std::ios_base::failure,
        HasReason("BIP155 TORv2 address with length 7 (should be 10)"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Valid TORv3.
    s << Span{ParseHex("04" // network type (TORv3)
                       "20" // address length
                       "79bcc625184b05194975c28b66b66b04" // address
                       "69f7f6556fb1ac3189a79b40dda32f1f")};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsTor());
    BOOST_CHECK(!addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(
        addr.ToStringAddr(),
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion");
    BOOST_REQUIRE(s.empty());

    // Invalid TORv3, with bogus length.
    s << Span{ParseHex("04" // network type (TORv3)
                       "00" // address length
                       "00" // address
                       )};
    BOOST_CHECK_EXCEPTION(
        s >> WithParams(ser_params, addr), std::ios_base::failure,
        HasReason("BIP155 TORv3 address with length 0 (should be 32)"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Valid I2P.
    s << Span{ParseHex("05"                               // network type (I2P)
                       "20"                               // address length
                       "a2894dabaec08c0051a481a6dac88b64" // address
                       "f98232ae42d4b6fd2fa81952dfe36a87")};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsI2P());
    BOOST_CHECK(!addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(
        addr.ToStringAddr(),
        "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p");
    BOOST_REQUIRE(s.empty());

    // Invalid I2P, with bogus length.
    s << Span{ParseHex("05" // network type (I2P)
                       "03" // address length
                       "00" // address
                       )};
    BOOST_CHECK_EXCEPTION(
        s >> WithParams(ser_params, addr), std::ios_base::failure,
        HasReason("BIP155 I2P address with length 3 (should be 32)"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Valid CJDNS.
    s << Span{ParseHex("06" // network type (CJDNS)
                       "10" // address length
                       "fc000001000200030004000500060007" // address
                       )};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsCJDNS());
    BOOST_CHECK(!addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "fc00:1:2:3:4:5:6:7");
    BOOST_REQUIRE(s.empty());

    // Invalid CJDNS, wrong prefix.
    s << Span{ParseHex("06" // network type (CJDNS)
                       "10" // address length
                       "aa000001000200030004000500060007" // address
                       )};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsCJDNS());
    BOOST_CHECK(!addr.IsValid());
    BOOST_REQUIRE(s.empty());

    // Invalid CJDNS, with bogus length.
    s << Span{ParseHex("06" // network type (CJDNS)
                       "01" // address length
                       "00" // address
                       )};
    BOOST_CHECK_EXCEPTION(
        s >> WithParams(ser_params, addr), std::ios_base::failure,
        HasReason("BIP155 CJDNS address with length 1 (should be 16)"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Unknown, with extreme length.
    s << Span{ParseHex("aa"         // network type (unknown)
                       "fe00000002" // address length (CompactSize's MAX_SIZE)
                       "01020304050607" // address
                       )};
    BOOST_CHECK_EXCEPTION(s >> WithParams(ser_params, addr),
                          std::ios_base::failure,
                          HasReason("Address too long: 33554432 > 512"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Unknown, with reasonable length.
    s << Span{ParseHex("aa"       // network type (unknown)
                       "04"       // address length
                       "01020304" // address
                       )};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(!addr.IsValid());
    BOOST_REQUIRE(s.empty());

    // Unknown, with zero length.
    s << Span{ParseHex("aa" // network type (unknown)
                       "00" // address length
                       ""   // address
                       )};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(!addr.IsValid());
    BOOST_REQUIRE(s.empty());
}

// prior to PR #14728, this test triggers an undefined behavior
BOOST_AUTO_TEST_CASE(ipv4_peer_with_ipv6_addrMe_test) {
    // set up local addresses; all that's necessary to reproduce the bug is
    // that a normal IPv4 address is among the entries, but if this address is
    // !IsRoutable the undefined behavior is easier to trigger deterministically
    in_addr raw_addr;
    raw_addr.s_addr = htonl(0x7f000001);
    const CNetAddr mapLocalHost_entry = CNetAddr(raw_addr);
    {
        LOCK(g_maplocalhost_mutex);
        LocalServiceInfo lsi;
        lsi.nScore = 23;
        lsi.nPort = 42;
        mapLocalHost[mapLocalHost_entry] = lsi;
    }

    // create a peer with an IPv4 address
    in_addr ipv4AddrPeer;
    ipv4AddrPeer.s_addr = 0xa0b0c001;
    CAddress addr = CAddress(CService(ipv4AddrPeer, 7777), NODE_NETWORK);
    std::unique_ptr<CNode> pnode = std::make_unique<CNode>(
        0, /*sock=*/nullptr, addr, /* nKeyedNetGroupIn */ 0,
        /* nLocalHostNonceIn */ 0, /* nLocalExtraEntropyIn */ 0, CAddress{},
        /* pszDest */ std::string{}, ConnectionType::OUTBOUND_FULL_RELAY,
        /* inbound_onion = */ false);
    pnode->fSuccessfullyConnected.store(true);

    // the peer claims to be reaching us via IPv6
    in6_addr ipv6AddrLocal;
    memset(ipv6AddrLocal.s6_addr, 0, 16);
    ipv6AddrLocal.s6_addr[0] = 0xcc;
    CAddress addrLocal = CAddress(CService(ipv6AddrLocal, 7777), NODE_NETWORK);
    pnode->SetAddrLocal(addrLocal);

    // before patch, this causes undefined behavior detectable with clang's
    // -fsanitize=memory
    GetLocalAddrForPeer(*pnode);

    // suppress no-checks-run warning; if this test fails, it's by triggering a
    // sanitizer
    BOOST_CHECK(1);

    // Cleanup, so that we don't confuse other tests.
    {
        LOCK(g_maplocalhost_mutex);
        mapLocalHost.erase(mapLocalHost_entry);
    }
}

BOOST_AUTO_TEST_CASE(get_local_addr_for_peer_port) {
    // Plain-address selection applies only while plain P2P listening is on.
    const bool old_plain{g_listen_plain_p2p};
    g_listen_plain_p2p = true;
    struct RestorePlain {
        bool old;
        ~RestorePlain() { g_listen_plain_p2p = old; }
    } restore_plain{old_plain};

    // Test that GetLocalAddrForPeer() properly selects the address to
    // self-advertise:
    //
    // 1. GetLocalAddrForPeer() calls GetLocalAddress() which returns an address
    // that is
    //    not routable.
    // 2. GetLocalAddrForPeer() overrides the address with whatever the peer has
    // told us
    //    he sees us as.
    // 2.1. For inbound connections we must override both the address and the
    // port. 2.2. For outbound connections we must override only the address.

    // Pretend that we bound to this port.
    const uint16_t bind_port = 20001;
    m_node.args->ForceSetArg("-bind", strprintf("3.4.5.6:%u", bind_port));

    // Our address:port as seen from the peer, completely different from the
    // above.
    in_addr peer_us_addr;
    peer_us_addr.s_addr = htonl(0x02030405);
    const CService peer_us{peer_us_addr, 20002};

    // Create a peer with a routable IPv4 address (outbound).
    in_addr peer_out_in_addr;
    peer_out_in_addr.s_addr = htonl(0x01020304);
    CNode peer_out{
        /*id=*/0,
        /*sock=*/nullptr,
        /*addrIn=*/CAddress{CService{peer_out_in_addr, 8333}, NODE_NETWORK},
        /*nKeyedNetGroupIn=*/0,
        /*nLocalHostNonceIn=*/0,
        /*nLocalExtraEntropyIn=*/0,
        /*addrBindIn=*/CAddress{},
        /*addrNameIn=*/std::string{},
        /*conn_type_in=*/ConnectionType::OUTBOUND_FULL_RELAY,
        /*inbound_onion=*/false};
    peer_out.fSuccessfullyConnected = true;
    peer_out.SetAddrLocal(peer_us);

    // Without the fix peer_us:8333 is chosen instead of the proper
    // peer_us:bind_port.
    auto chosen_local_addr = GetLocalAddrForPeer(peer_out);
    BOOST_REQUIRE(chosen_local_addr);
    const CService expected{peer_us_addr, bind_port};
    BOOST_CHECK(*chosen_local_addr == expected);

    // Create a peer with a routable IPv4 address (inbound).
    in_addr peer_in_in_addr;
    peer_in_in_addr.s_addr = htonl(0x05060708);
    CNode peer_in{
        /*id=*/0,
        /*sock=*/nullptr,
        /*addrIn=*/CAddress{CService{peer_in_in_addr, 8333}, NODE_NETWORK},
        /*nKeyedNetGroupIn=*/0,
        /*nLocalHostNonceIn=*/0,
        /*nLocalExtraEntropyIn=*/0,
        /*addrBindIn=*/CAddress{},
        /*addrNameIn=*/std::string{},
        /*conn_type_in=*/ConnectionType::INBOUND,
        /*inbound_onion=*/false};
    peer_in.fSuccessfullyConnected = true;
    peer_in.SetAddrLocal(peer_us);

    // Without the fix peer_us:8333 is chosen instead of the proper
    // peer_us:peer_us.GetPort().
    chosen_local_addr = GetLocalAddrForPeer(peer_in);
    BOOST_REQUIRE(chosen_local_addr);
    BOOST_CHECK(*chosen_local_addr == peer_us);

    // An inbound WebSocket peer reached our HTTP/WebSocket port, not our P2P
    // port: only the address it saw may be used, as for outbound peers.
    CNode peer_ws{
        /*id=*/0,
        /*sock=*/nullptr,
        /*addrIn=*/CAddress{CService{peer_in_in_addr, 8333}, NODE_NETWORK},
        /*nKeyedNetGroupIn=*/0,
        /*nLocalHostNonceIn=*/0,
        /*nLocalExtraEntropyIn=*/0,
        /*addrBindIn=*/CAddress{},
        /*addrNameIn=*/std::string{},
        /*conn_type_in=*/ConnectionType::INBOUND,
        /*inbound_onion=*/false,
        CNodeOptions{.websocket_info =
                         std::make_shared<WebSocketTransportInfo>()}};
    peer_ws.fSuccessfullyConnected = true;
    peer_ws.SetAddrLocal(peer_us);
    chosen_local_addr = GetLocalAddrForPeer(peer_ws);
    BOOST_REQUIRE(chosen_local_addr);
    BOOST_CHECK(*chosen_local_addr == expected);

    m_node.args->ForceSetArg("-bind", "");
}

BOOST_AUTO_TEST_CASE(plain_p2p_off_advertises_no_plain_address) {
    // -p2prawlisten=0: peers cannot reach us with plain P2P, so no IP
    // address (ours, discovered, or as a peer sees us) is ever advertised;
    // a NET_WSS one (-externaldomain) still is.
    g_listen_plain_p2p = false;

    in_addr ip;
    ip.s_addr = htonl(0x03040506);
    const CService plain{ip, 20001};
    BOOST_CHECK(!AddLocal(plain, LOCAL_MANUAL));
    BOOST_CHECK(!AddLocal(plain, LOCAL_BIND));
    BOOST_CHECK(!IsLocal(plain));

    CNetAddr domain;
    BOOST_REQUIRE(domain.SetWSSDomain("node.example.com"));
    const CService wss{domain, 443};
    BOOST_CHECK(AddLocal(wss, LOCAL_MANUAL));

    in_addr peer_us_addr;
    peer_us_addr.s_addr = htonl(0x02030405);
    const CService peer_us{peer_us_addr, 20002};
    in_addr peer_in_addr;
    peer_in_addr.s_addr = htonl(0x01020304);
    for (const auto conn_type :
         {ConnectionType::OUTBOUND_FULL_RELAY, ConnectionType::INBOUND}) {
        CNode peer{/*id=*/0,
                   /*sock=*/nullptr,
                   /*addrIn=*/
                   CAddress{CService{peer_in_addr, 8333}, NODE_NETWORK},
                   /*nKeyedNetGroupIn=*/0,
                   /*nLocalHostNonceIn=*/0,
                   /*nLocalExtraEntropyIn=*/0,
                   /*addrBindIn=*/CAddress{},
                   /*addrNameIn=*/std::string{},
                   /*conn_type_in=*/conn_type,
                   /*inbound_onion=*/false};
        peer.fSuccessfullyConnected = true;
        peer.SetAddrLocal(peer_us);
        BOOST_CHECK(!IsPeerAddrLocalGood(&peer));
        // Repeated: the peer's view of us used to be picked at random.
        for (int i = 0; i < 20; ++i) {
            const auto chosen{GetLocalAddrForPeer(peer)};
            BOOST_REQUIRE(chosen);
            BOOST_CHECK(chosen->IsWSS());
            BOOST_CHECK(*chosen == wss);
        }
        RemoveLocal(wss);
        BOOST_CHECK(!GetLocalAddrForPeer(peer));
        BOOST_CHECK(AddLocal(wss, LOCAL_MANUAL));
    }
    RemoveLocal(wss);

    // Lotus V2's default is plain P2P off. Leave that default in place.
    g_listen_plain_p2p = false;
    BOOST_CHECK(!AddLocal(plain, LOCAL_MANUAL));
    BOOST_CHECK(!IsLocal(plain));
}

BOOST_AUTO_TEST_CASE(p2p_listen_args) {
    const auto check{[](const std::vector<std::pair<std::string, std::string>>
                            &settings,
                        bool interaction = true) {
        ArgsManager args;
        // As bitcoind sets it.
        args.SoftSetBoolArg("-server", true);
        for (const auto &[name, value] : settings) {
            args.ForceSetArg(name, value);
        }
        if (interaction) {
            InitParameterInteraction(args);
        }
        std::vector<bilingual_str> warnings;
        auto error{CheckP2PListenArgs(args, warnings)};
        return std::make_tuple(error ? error->original : std::string{},
                               warnings.size(),
                               GetP2PWebSocketListen(args));
    }};
    const auto ok{[&](const std::vector<std::pair<std::string, std::string>>
                          &settings,
                      size_t n_warnings = 0) {
        const auto [error, warnings, ws]{check(settings)};
        BOOST_CHECK_MESSAGE(error.empty(), error);
        BOOST_CHECK_EQUAL(warnings, n_warnings);
        return ws;
    }};
    const auto fails{
        [&](const std::vector<std::pair<std::string, std::string>> &settings,
            const std::string &needle) {
            const auto [error, warnings, ws]{check(settings)};
            BOOST_CHECK_MESSAGE(error.find(needle) != std::string::npos,
                                "\"" + error + "\" lacks \"" + needle + "\"");
        }};

    // Defaults: WebSocket listening is on. Raw P2P is rejected.
    BOOST_CHECK(ok({}));
    fails({{"-p2prawlisten", "1"}}, "raw P2P");

    fails({{"-p2pwslisten", "0"}}, "-p2pwslisten=0 needs -listen=0");
    BOOST_CHECK(ok({{"-p2pwslisten", "1"}}));

    // WebSocket only is the ordinary listening mode.
    BOOST_CHECK(ok({{"-p2prawlisten", "0"}}));
    // Neither transport while still listening is refused up front.
    fails({{"-p2prawlisten", "0"}, {"-p2pwslisten", "0"}},
          "-p2pwslisten=0 needs -listen=0");
    ok({{"-listen", "0"}, {"-p2prawlisten", "0"}, {"-p2pwslisten", "0"}}, 0);

    // The P2P port's listeners serve WebSocket too.
    BOOST_CHECK(ok({{"-p2prawlisten", "0"}, {"-bind", "127.0.0.1:1234"}}));
    BOOST_CHECK(
        ok({{"-p2prawlisten", "0"}, {"-whitebind", "noban@127.0.0.1:1234"}}));
    // Listening with WebSocket off is refused before bind is considered.
    fails({{"-p2prawlisten", "0"},
           {"-p2pwslisten", "0"},
           {"-bind", "127.0.0.1:1234"}},
          "-p2pwslisten=0 needs -listen=0");
    fails({{"-p2prawlisten", "0"},
           {"-p2pwslisten", "0"},
           {"-whitebind", "noban@127.0.0.1:1234"}},
          "-p2pwslisten=0 needs -listen=0");
    // Options that need raw P2P are refused, not ignored.
    fails({{"-p2prawlisten", "0"}, {"-bind", "127.0.0.1:1234=onion"}},
          "=onion");
    fails({{"-p2prawlisten", "0"}, {"-externalip", "1.2.3.4"}},
          "-externalip");
    fails({{"-p2prawlisten", "0"}, {"-listenonion", "1"}}, "-listenonion");
    fails({{"-p2prawlisten", "0"},
           {"-i2psam", "127.0.0.1:7656"},
           {"-i2pacceptincoming", "1"}},
          "-i2pacceptincoming");
    // ... but only these explicit settings: the defaults are turned off.
    {
        ArgsManager args;
        args.ForceSetArg("-p2prawlisten", "0");
        InitParameterInteraction(args);
        BOOST_CHECK(!args.GetBoolArg("-listenonion", true));
        BOOST_CHECK(!args.GetBoolArg("-i2pacceptincoming", true));
        BOOST_CHECK(!args.GetBoolArg("-discover", true));
        BOOST_CHECK(!args.GetBoolArg("-natpmp", true));
        // -listen keeps its default.
        BOOST_CHECK(args.GetBoolArg("-listen", DEFAULT_LISTEN));
    }
    // -bind still soft-sets -listen=1, as before.
    fails({{"-p2prawlisten", "0"},
           {"-p2pwslisten", "0"},
           {"-proxy", "127.0.0.1:9050"},
           {"-bind", "127.0.0.1:1234"}},
          "-p2pwslisten=0 needs -listen=0");
    // -server=0 does not add a warning once raw P2P is already off.
    {
        const auto [error, warnings,
                    ws]{check({{"-p2prawlisten", "0"}, {"-server", "0"}})};
        BOOST_CHECK_EQUAL(error, "");
        BOOST_CHECK_EQUAL(warnings, 0U);
    }
    // Not listening: -p2prawlisten=0 changes nothing.
    ok({{"-listen", "0"}, {"-p2prawlisten", "0"}, {"-externalip", "1.2.3.4"}});
}

BOOST_AUTO_TEST_CASE(classify_p2p_port_bytes) {
    using P = P2PPortProtocol;
    const auto classify{[](const std::vector<uint8_t> &bytes,
                           const CMessageHeader::MessageMagic &magic) {
        return ClassifyP2PPortBytes(bytes, magic);
    }};
    // Every network's magic: raw P2P from the first byte.
    for (const auto network :
         {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST}) {
        const auto magic{CreateChainParams(*m_node.args, network)->NetMagic()};
        BOOST_CHECK(classify({magic[0]}, magic) == P::PLAIN);
        BOOST_CHECK(classify({magic.begin(), magic.end()}, magic) == P::PLAIN);
        BOOST_CHECK(classify({}, magic) == P::UNDECIDED);
        // TLS: a handshake record of TLS 1.0-1.3.
        BOOST_CHECK(classify({0x16}, magic) == P::UNDECIDED);
        BOOST_CHECK(classify({0x16, 0x03}, magic) == P::WEBSOCKET);
        BOOST_CHECK(classify({0x16, 0x03, 0x01, 0x02}, magic) == P::WEBSOCKET);
        BOOST_CHECK(classify({0x16, 0x02}, magic) == P::PLAIN);
        // HTTP: only GET, as a WebSocket upgrade needs.
        BOOST_CHECK(classify({'G'}, magic) == P::UNDECIDED);
        BOOST_CHECK(classify({'G', 'E', 'T'}, magic) == P::UNDECIDED);
        BOOST_CHECK(classify({'G', 'E', 'T', ' '}, magic) == P::WEBSOCKET);
        BOOST_CHECK(classify({'G', 'E', 'T', 'x'}, magic) == P::PLAIN);
        BOOST_CHECK(classify({'P', 'O', 'S', 'T'}, magic) == P::PLAIN);
        // Anything else is left to raw P2P, which rejects it.
        BOOST_CHECK(classify({0x00}, magic) == P::PLAIN);
    }
    // A magic that could also start TLS or HTTP waits for 4 bytes.
    const CMessageHeader::MessageMagic tls_like{0x16, 0x03, 0xaa, 0xbb};
    BOOST_CHECK(classify({0x16, 0x03}, tls_like) == P::UNDECIDED);
    BOOST_CHECK(classify({0x16, 0x03, 0xaa, 0xbb}, tls_like) == P::PLAIN);
    BOOST_CHECK(classify({0x16, 0x03, 0x01, 0x00}, tls_like) == P::WEBSOCKET);
    const CMessageHeader::MessageMagic get_like{'G', 'E', 'T', '!'};
    BOOST_CHECK(classify({'G', 'E', 'T'}, get_like) == P::UNDECIDED);
    BOOST_CHECK(classify({'G', 'E', 'T', '!'}, get_like) == P::PLAIN);
    BOOST_CHECK(classify({'G', 'E', 'T', ' '}, get_like) == P::WEBSOCKET);
}

BOOST_AUTO_TEST_CASE(avalanche_statistics) {
    const std::vector<std::tuple<uint32_t, uint32_t, double>> testCases = {
        // {step, tau, decay_factor}
        {10, 100, 1. - std::exp(-1. * 10 / 100)},
        // Current defaults
        {AVALANCHE_STATISTICS_REFRESH_PERIOD.count(),
         AVALANCHE_STATISTICS_TIME_CONSTANT.count(),
         AVALANCHE_STATISTICS_DECAY_FACTOR},
    };
    for (const auto &[step, tau, decayFactor] : testCases) {
        in_addr ipv4Addr;
        ipv4Addr.s_addr = 0xa0b0c001;
        CAddress addr = CAddress(CService(ipv4Addr, 7777), NODE_NETWORK);
        std::unique_ptr<CNode> pnode = std::make_unique<CNode>(
            0, /*sock=*/nullptr, addr, 0, 0, 0, CAddress(), std::string{},
            ConnectionType::OUTBOUND_FULL_RELAY, false);
        pnode->m_avalanche_enabled = true;

        double previousScore = pnode->getAvailabilityScore();
        BOOST_CHECK_SMALL(previousScore, 1e-6);

        // Check the statistics follow an exponential response for 1 to 10 tau
        for (size_t i = 1; i <= 10; i++) {
            for (uint32_t j = 0; j < tau; j += step) {
                pnode->invsPolled(1);
                // Always respond to everything correctly
                pnode->invsVoted(1);

                pnode->updateAvailabilityScore(decayFactor);

                // Expect a monotonic rise
                double currentScore = pnode->getAvailabilityScore();
                BOOST_CHECK_GE(currentScore, previousScore);
                previousScore = currentScore;
            }

            // We expect (1 - e^-i) after i * tau. The tolerance is expressed
            // as a percentage, and we add a (large) 0.1% margin to account for
            // floating point errors.
            BOOST_CHECK_CLOSE(previousScore, -1 * std::expm1(-1. * i),
                              100.1 / tau);
        }

        // After 10 tau we should be very close to 100% (about 99.995%)
        BOOST_CHECK_CLOSE(previousScore, 1., 0.01);

        for (size_t i = 1; i <= 3; i++) {
            for (uint32_t j = 0; j < tau; j += step) {
                pnode->invsPolled(2);

                // Stop responding to the polls.
                pnode->invsVoted(1);

                pnode->updateAvailabilityScore(decayFactor);

                // Expect a monotonic fall
                double currentScore = pnode->getAvailabilityScore();
                BOOST_CHECK_LE(currentScore, previousScore);
                previousScore = currentScore;
            }

            // There is a slight error in the expected value because we did not
            // start the decay at exactly 100%, but the 0.1% margin is at least
            // an order of magnitude larger than the expected error so it
            // doesn't matter.
            BOOST_CHECK_CLOSE(previousScore, 1. + std::expm1(-1. * i),
                              100.1 / tau);
        }

        // After 3 more tau we should be under 5%
        BOOST_CHECK_LT(previousScore, .05);

        for (size_t i = 1; i <= 100; i++) {
            pnode->invsPolled(10);

            // Completely stop responding to the polls.
            pnode->invsVoted(0);

            pnode->updateAvailabilityScore(decayFactor);

            // It's still a monotonic fall, and the score should turn negative.
            double currentScore = pnode->getAvailabilityScore();
            BOOST_CHECK_LE(currentScore, previousScore);
            BOOST_CHECK_LE(currentScore, 0.);
            previousScore = currentScore;
        }
    }
}

BOOST_AUTO_TEST_CASE(get_extra_full_outbound_count) {
    CConnmanTest connman(m_node.chainman->GetConfig(), 0x1337, 0x1337,
                         *m_node.addrman);

    auto checkExtraFullOutboundCount = [&](size_t fullOutboundCount,
                                           size_t avalancheOutboundCount,
                                           int expectedExtraCount) {
        connman.ClearNodes();
        for (size_t i = 0; i < fullOutboundCount; i++) {
            connman.AddNode(ConnectionType::OUTBOUND_FULL_RELAY);
        }
        for (size_t i = 0; i < avalancheOutboundCount; i++) {
            connman.AddNode(ConnectionType::AVALANCHE_OUTBOUND);
        }
        BOOST_CHECK_EQUAL(connman.GetExtraFullOutboundCount(),
                          expectedExtraCount);
    };

    connman.SetMaxOutbounds(0, 0);
    checkExtraFullOutboundCount(0, 0, 0);
    checkExtraFullOutboundCount(1, 0, 1);
    checkExtraFullOutboundCount(0, 1, 1);
    checkExtraFullOutboundCount(5, 5, 10);

    connman.SetMaxOutbounds(4, 0);
    checkExtraFullOutboundCount(0, 0, 0);
    checkExtraFullOutboundCount(1, 0, 0);
    checkExtraFullOutboundCount(0, 1, 0);
    checkExtraFullOutboundCount(4, 0, 0);
    checkExtraFullOutboundCount(0, 4, 0);
    checkExtraFullOutboundCount(2, 2, 0);
    checkExtraFullOutboundCount(5, 5, 6);

    connman.SetMaxOutbounds(4, 4);
    checkExtraFullOutboundCount(0, 0, 0);
    checkExtraFullOutboundCount(1, 0, 0);
    checkExtraFullOutboundCount(0, 1, 0);
    checkExtraFullOutboundCount(4, 0, 0);
    checkExtraFullOutboundCount(0, 4, 0);
    checkExtraFullOutboundCount(4, 4, 0);
    checkExtraFullOutboundCount(5, 5, 2);
}

BOOST_AUTO_TEST_CASE(net_group_limit) {
    CConnman::Options options;
    auto freshConnman = [&]() {
        m_node.addrman = std::make_unique<AddrMan>(
            /*asmap=*/std::vector<bool>(), /*deterministic=*/true,
            /*consistency_check_ratio=*/0);
        m_node.connman = std::make_unique<CConnmanTest>(
            m_node.chainman->GetConfig(), 0x1337, 0x1337, *m_node.addrman);

        options.nMaxConnections = 200;
        options.m_max_outbound_full_relay = 8;
        options.m_max_avalanche_outbound = 60;

        auto connman = static_cast<CConnmanTest *>(m_node.connman.get());
        connman->Init(options);

        return connman;
    };

    // Single full relay outbound is no problem
    BOOST_CHECK(freshConnman()->checkContiguousAddressesConnection(
        {
            // group, services, quantity
            {0, NODE_NETWORK, 1},
        },
        1, // Expected full-relay outbound count
        0  // Expected avalanche outbound count
        ));

    // Adding more contiguous full relay outbounds fails due to network group
    // limitation
    BOOST_CHECK(freshConnman()->checkContiguousAddressesConnection(
        {
            // group, services, quantity
            {0, NODE_NETWORK, 3},
        },
        1, // Expected full-relay outbound count
        0  // Expected avalanche outbound count
        ));

    // Outbounds from different groups can be connected
    BOOST_CHECK(freshConnman()->checkContiguousAddressesConnection(
        {
            // group, services, quantity
            {0, NODE_NETWORK, 1},
            {1, NODE_NETWORK, 1},
            {2, NODE_NETWORK, 1},
        },
        3, // Expected full-relay outbound count
        0  // Expected avalanche outbound count
        ));

    // Up to the max
    BOOST_CHECK(freshConnman()->checkContiguousAddressesConnection(
        {
            // group, services, quantity
            {0, NODE_NETWORK, 1},
            {1, NODE_NETWORK, 1},
            {2, NODE_NETWORK, 1},
            {3, NODE_NETWORK, 1},
            {4, NODE_NETWORK, 1},
            {5, NODE_NETWORK, 1},
            {6, NODE_NETWORK, 1},
            {7, NODE_NETWORK, 1},
            {8, NODE_NETWORK, 1},
            {9, NODE_NETWORK, 1},
            {10, NODE_NETWORK, 1},
            {11, NODE_NETWORK, 1},
        },
        options.m_max_outbound_full_relay, // Expected full-relay outbound count
        0                                  // Expected avalanche outbound count
        ));

    // Avalanche outbounds are prioritized, so contiguous full relay outbounds
    // will fail due to network group limitation
    BOOST_CHECK(freshConnman()->checkContiguousAddressesConnection(
        {
            // group, services, quantity
            {0, NODE_NETWORK | NODE_AVALANCHE, 1},
            {0, NODE_NETWORK, 3},
        },
        0, // Expected full-relay outbound count
        1  // Expected avalanche outbound count
        ));

    // Adding more avalanche outbounds is fine
    BOOST_CHECK(freshConnman()->checkContiguousAddressesConnection(
        {
            // group, services, quantity
            {0, NODE_NETWORK | NODE_AVALANCHE, 3},
            {0, NODE_NETWORK, 3},
        },
        0, // Expected full-relay outbound count
        3  // Expected avalanche outbound count
        ));

    // Group limit still applies to non avalanche outbounds, which also remain
    // capped to the max from the connman options.
    BOOST_CHECK(freshConnman()->checkContiguousAddressesConnection(
        {
            // group, services, quantity
            {0, NODE_NETWORK | NODE_AVALANCHE, 50},
            {1, NODE_NETWORK, 10},
            {2, NODE_NETWORK, 10},
            {3, NODE_NETWORK, 10},
            {4, NODE_NETWORK, 10},
            {5, NODE_NETWORK, 10},
            {6, NODE_NETWORK, 10},
            {7, NODE_NETWORK, 10},
            {8, NODE_NETWORK, 10},
            {9, NODE_NETWORK, 10},
            {10, NODE_NETWORK, 10},
            {11, NODE_NETWORK, 10},
        },
        options.m_max_outbound_full_relay, // Expected full-relay outbound count
        50                                 // Expected avalanche outbound count
        ));
}

BOOST_AUTO_TEST_CASE(initial_advertise_from_version_message) {
    // The advertised address is a plain P2P endpoint, which Lotus V2 learns
    // only while plain listening is enabled.
    const bool old_plain{g_listen_plain_p2p};
    g_listen_plain_p2p = true;
    struct RestorePlain {
        bool old;
        ~RestorePlain() { g_listen_plain_p2p = old; }
    } restore_plain{old_plain};

    LOCK(NetEventsInterface::g_msgproc_mutex);

    // Tests the following scenario:
    // * -bind=3.4.5.6:20001 is specified
    // * we make an outbound connection to a peer
    // * the peer reports he sees us as 2.3.4.5:20002 in the version message
    //   (20002 is a random port assigned by our OS for the outgoing TCP
    //   connection, we cannot accept connections to it)
    // * we should self-advertise to that peer as 2.3.4.5:20001

    // Pretend that we bound to this port.
    const uint16_t bind_port = 20001;
    m_node.args->ForceSetArg("-bind", strprintf("3.4.5.6:%u", bind_port));
    m_node.connman->SetCaptureMessages(true);

    // Our address:port as seen from the peer - 2.3.4.5:20002 (different from
    // the above).
    in_addr peer_us_addr;
    peer_us_addr.s_addr = htonl(0x02030405);
    const CService peer_us{peer_us_addr, 20002};

    // Create a peer with a routable IPv4 address.
    in_addr peer_in_addr;
    peer_in_addr.s_addr = htonl(0x01020304);
    CNode peer{/*id=*/0,
               /*sock=*/nullptr,
               /*addrIn=*/CAddress{CService{peer_in_addr, 8333}, NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0,
               /*nLocalHostNonceIn=*/0,
               /*nLocalExtraEntropyIn=*/0,
               /*addrBindIn=*/CAddress{},
               /*addrNameIn=*/std::string{},
               /*conn_type_in=*/ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false};

    const uint64_t services{NODE_NETWORK};
    const int64_t time{Params().GenesisBlock().GetBlockTime()};

    // Force ChainstateManager::IsInitialBlockDownload() to return false.
    // Otherwise PushAddress() isn't called by PeerManager::ProcessMessage().
    auto &chainman = static_cast<TestChainstateManager &>(*m_node.chainman);
    chainman.JumpOutOfIbd();

    const Config &config = m_node.chainman->GetConfig();

    m_node.peerman->InitializeNode(config, peer, NODE_NETWORK);

    std::atomic<bool> interrupt_dummy{false};
    NodeClock::time_point time_received_dummy{NodeClock::epoch};

    const auto msg_version = NetMsg::Make(
        NetMsgType::VERSION, PROTOCOL_VERSION, services, time, services,
        WithParams(CAddress::V1_NETWORK, peer_us), services,
        WithParams(CNetAddr::V1, CService{}), uint64_t{1}, std::string{},
        int32_t{0}, true, uint64_t{1}, Params().GenesisBlock().GetHash());
    DataStream msg_version_stream{msg_version.data};

    m_node.peerman->ProcessMessage(config, peer, NetMsgType::VERSION,
                                   msg_version_stream, time_received_dummy,
                                   interrupt_dummy);

    const auto msg_verack = NetMsg::Make(NetMsgType::VERACK);
    DataStream msg_verack_stream{msg_verack.data};

    // Will set peer.fSuccessfullyConnected to true (necessary in
    // SendMessages()).
    m_node.peerman->ProcessMessage(config, peer, NetMsgType::VERACK,
                                   msg_verack_stream, time_received_dummy,
                                   interrupt_dummy);

    // Ensure that peer_us_addr:bind_port is sent to the peer.
    const CService expected{peer_us_addr, bind_port};
    bool sent{false};

    const auto CaptureMessageOrig = CaptureMessage;
    CaptureMessage =
        [&sent, &expected](const CAddress &addr, const std::string &msg_type,
                           Span<const uint8_t> data, bool is_incoming) -> void {
        if (!is_incoming && msg_type == "addr") {
            DataStream s{data};
            std::vector<CAddress> addresses;

            s >> WithParams(CAddress::V1_NETWORK, addresses);

            for (const auto &deserialized_addr : addresses) {
                if (deserialized_addr == expected) {
                    sent = true;
                    return;
                }
            }
        }
    };

    m_node.peerman->SendMessages(config, &peer);

    BOOST_CHECK(sent);

    CaptureMessage = CaptureMessageOrig;
    chainman.ResetIbd();

    m_node.peerman->FinalizeNode(config, peer);

    m_node.connman->SetCaptureMessages(false);
    m_node.args->ForceSetArg("-bind", "");
    // PeerManager::ProcessMessage() calls AddTimeData() which changes the
    // internal state in timedata.cpp and later confuses the test
    // "timedata_tests/addtimedata". Thus reset that state as it was before our
    // test was run.
    TestOnlyResetTimeData();
}

BOOST_AUTO_TEST_CASE(version_genesis_handshake) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const Config &config = m_node.chainman->GetConfig();
    const BlockHash expected_genesis{
        config.GetChainParams().GenesisBlock().GetHash()};
    const uint64_t services{NODE_NETWORK};
    const int64_t now{config.GetChainParams().GenesisBlock().GetBlockTime()};
    std::atomic<bool> interrupt_dummy{false};
    NodeClock::time_point time_received_dummy{NodeClock::epoch};

    auto make_peer = [](NodeId id, ConnectionType conn_type) {
        in_addr peer_in_addr;
        peer_in_addr.s_addr = htonl(0x01020304 + uint32_t(id));
        return CNode{
            id,
            /*sock=*/nullptr,
            /*addrIn=*/CAddress{CService{peer_in_addr, 8333}, NODE_NETWORK},
            /*nKeyedNetGroupIn=*/0,
            /*nLocalHostNonceIn=*/uint64_t(100 + id),
            /*nLocalExtraEntropyIn=*/uint64_t(200 + id),
            /*addrBindIn=*/CAddress{},
            /*addrNameIn=*/std::string{},
            /*conn_type_in=*/conn_type,
            /*inbound_onion=*/false};
    };

    auto make_version = [&](int32_t version,
                            std::optional<BlockHash> genesis_opt,
                            size_t truncate_genesis_bytes = 0) {
        if (!genesis_opt) {
            return NetMsg::Make(NetMsgType::VERSION, version, services, now,
                                services, WithParams(CNetAddr::V1, CService{}),
                                services, WithParams(CNetAddr::V1, CService{}),
                                uint64_t{42}, std::string{"/test/"}, int32_t{0},
                                true, uint64_t{7});
        }
        auto msg = NetMsg::Make(NetMsgType::VERSION, version, services, now,
                                services, WithParams(CNetAddr::V1, CService{}),
                                services, WithParams(CNetAddr::V1, CService{}),
                                uint64_t{42}, std::string{"/test/"}, int32_t{0},
                                true, uint64_t{7}, *genesis_opt);
        if (truncate_genesis_bytes > 0) {
            msg.data.resize(msg.data.size() - truncate_genesis_bytes);
        }
        return msg;
    };

    m_node.connman->SetCaptureMessages(true);
    const auto CaptureMessageOrig = CaptureMessage;
    std::vector<std::pair<std::string, std::vector<uint8_t>>> sent_msgs;
    CaptureMessage = [&sent_msgs](const CAddress &, const std::string &msg_type,
                                  Span<const uint8_t> data, bool is_incoming) {
        if (!is_incoming) {
            sent_msgs.emplace_back(
                msg_type, std::vector<uint8_t>(data.begin(), data.end()));
        }
    };

    // 1. Matching genesis hash completes VERSION and queues VERSION + VERACK,
    //    and our VERSION carries the local chain's genesis block hash.
    {
        sent_msgs.clear();
        CNode peer = make_peer(1, ConnectionType::INBOUND);
        m_node.peerman->InitializeNode(config, peer, NODE_NETWORK);
        auto msg = make_version(PROTOCOL_VERSION, expected_genesis);
        DataStream stream{msg.data};
        m_node.peerman->ProcessMessage(config, peer, NetMsgType::VERSION,
                                       stream, time_received_dummy,
                                       interrupt_dummy);
        BOOST_CHECK(!peer.fDisconnect);
        BOOST_CHECK_EQUAL(peer.nVersion, PROTOCOL_VERSION);
        bool saw_version{false};
        bool saw_verack{false};
        for (const auto &[type, payload] : sent_msgs) {
            if (type == NetMsgType::VERSION) {
                saw_version = true;
                BOOST_REQUIRE_GE(payload.size(), BlockHash::size());
                DataStream out_stream{Span<const uint8_t>{
                    payload.data() + payload.size() - BlockHash::size(),
                    BlockHash::size()}};
                BlockHash sent_genesis;
                out_stream >> sent_genesis;
                BOOST_CHECK(sent_genesis == expected_genesis);
            } else if (type == NetMsgType::VERACK) {
                saw_verack = true;
            }
        }
        BOOST_CHECK(saw_version);
        BOOST_CHECK(saw_verack);
        m_node.peerman->FinalizeNode(config, peer);
    }

    // 2. Mismatched genesis hash disconnects before sending VERSION or VERACK.
    {
        sent_msgs.clear();
        BlockHash wrong_genesis{expected_genesis};
        wrong_genesis.begin()[0] ^= 0xff;
        CNode peer = make_peer(2, ConnectionType::INBOUND);
        m_node.peerman->InitializeNode(config, peer, NODE_NETWORK);
        auto msg = make_version(PROTOCOL_VERSION, wrong_genesis);
        DataStream stream{msg.data};
        m_node.peerman->ProcessMessage(config, peer, NetMsgType::VERSION,
                                       stream, time_received_dummy,
                                       interrupt_dummy);
        BOOST_CHECK(peer.fDisconnect);
        BOOST_CHECK_EQUAL(peer.nVersion, 0);
        BOOST_CHECK(sent_msgs.empty());
        m_node.peerman->FinalizeNode(config, peer);
    }

    // 3. Missing trailing 32-byte genesis hash disconnects before VERACK.
    {
        sent_msgs.clear();
        CNode peer = make_peer(3, ConnectionType::INBOUND);
        m_node.peerman->InitializeNode(config, peer, NODE_NETWORK);
        auto msg = make_version(PROTOCOL_VERSION, std::nullopt);
        DataStream stream{msg.data};
        m_node.peerman->ProcessMessage(config, peer, NetMsgType::VERSION,
                                       stream, time_received_dummy,
                                       interrupt_dummy);
        BOOST_CHECK(peer.fDisconnect);
        BOOST_CHECK_EQUAL(peer.nVersion, 0);
        BOOST_CHECK(sent_msgs.empty());
        m_node.peerman->FinalizeNode(config, peer);
    }

    // 4. Partially truncated genesis hash (16 bytes) disconnects before VERACK.
    {
        sent_msgs.clear();
        CNode peer = make_peer(4, ConnectionType::INBOUND);
        m_node.peerman->InitializeNode(config, peer, NODE_NETWORK);
        auto msg = make_version(PROTOCOL_VERSION, expected_genesis,
                                /*truncate_genesis_bytes=*/16);
        DataStream stream{msg.data};
        m_node.peerman->ProcessMessage(config, peer, NetMsgType::VERSION,
                                       stream, time_received_dummy,
                                       interrupt_dummy);
        BOOST_CHECK(peer.fDisconnect);
        BOOST_CHECK_EQUAL(peer.nVersion, 0);
        BOOST_CHECK(sent_msgs.empty());
        m_node.peerman->FinalizeNode(config, peer);
    }

    // 5. Old protocol version (70017), even with matching genesis hash,
    //    disconnects before VERACK.
    {
        sent_msgs.clear();
        CNode peer = make_peer(5, ConnectionType::INBOUND);
        m_node.peerman->InitializeNode(config, peer, NODE_NETWORK);
        auto msg = make_version(MIN_PEER_PROTO_VERSION - 1, expected_genesis);
        DataStream stream{msg.data};
        m_node.peerman->ProcessMessage(config, peer, NetMsgType::VERSION,
                                       stream, time_received_dummy,
                                       interrupt_dummy);
        BOOST_CHECK(peer.fDisconnect);
        BOOST_CHECK_EQUAL(peer.nVersion, 0);
        BOOST_CHECK(sent_msgs.empty());
        m_node.peerman->FinalizeNode(config, peer);
    }

    CaptureMessage = CaptureMessageOrig;
    m_node.connman->SetCaptureMessages(false);
}

BOOST_AUTO_TEST_CASE(already_connected_to_address) {
    CConnmanTest connman(m_node.chainman->GetConfig(), 0x1337, 0x1337,
                         *m_node.addrman);

    CNetAddr ip1 = ip(FastRandomContext().rand<uint32_t>());
    CNetAddr ip2 = ip(FastRandomContext().rand<uint32_t>());
    BOOST_CHECK_NE(ip1.ToStringAddr(), ip2.ToStringAddr());

    CAddress ip1port1{{ip1, 2001}, NODE_NETWORK};
    CAddress ip1port2{{ip1, 2002}, NODE_NETWORK};
    CAddress ip2port1{{ip2, 2001}, NODE_NETWORK};

    BOOST_CHECK(!connman.AlreadyConnectedToAddress(ip1port1));
    connman.AddNode(ip1port1, ConnectionType::OUTBOUND_FULL_RELAY);
    BOOST_CHECK(connman.AlreadyConnectedToAddress(ip1port1));

    // Different IP, same port
    BOOST_CHECK(!connman.AlreadyConnectedToAddress(ip2port1));
    connman.AddNode(ip2port1, ConnectionType::OUTBOUND_FULL_RELAY);
    BOOST_CHECK(connman.AlreadyConnectedToAddress(ip2port1));

    // Same IP, different port
    BOOST_CHECK(connman.AlreadyConnectedToAddress(ip1port2));
}

BOOST_AUTO_TEST_CASE(inactivity_check) {
    NodeClock::time_point now{GetTime<std::chrono::seconds>()};
    SetMockTime(TicksSinceEpoch<std::chrono::seconds>(now));

    CConnmanTest connman(m_node.chainman->GetConfig(), 0x1337, 0x1337,
                         *m_node.addrman);
    CConnman::Options options;
    options.m_peer_connect_timeout = DEFAULT_PEER_CONNECT_TIMEOUT;
    connman.Init(options);

    auto addNode = [&]() -> CNode * {
        connman.AddNode(ConnectionType::OUTBOUND_FULL_RELAY);
        return connman.GetNode();
    };

    auto checkInactivity = [&](CNode *node, bool expect_disconnect) {
        BOOST_CHECK_EQUAL(connman.TestInactivityCheck(*node),
                          expect_disconnect);
    };

    auto bumpMockTime = [&](std::chrono::seconds offset) {
        now += offset;
        SetMockTime(TicksSinceEpoch<std::chrono::seconds>(now));
    };

    const std::chrono::seconds peer_timeout{DEFAULT_PEER_CONNECT_TIMEOUT};

    // Peer timeout after connect
    {
        CNode *node = addNode();

        bumpMockTime(peer_timeout);
        checkInactivity(node, false);

        bumpMockTime(1s);
        // no message in first <peer_timeout> seconds
        checkInactivity(node, true);

        // We received some data, but did not send any
        node->m_last_recv = now;
        node->m_last_send = NodeClock::epoch;
        checkInactivity(node, true);

        // We sent some data, but did not receive any
        node->m_last_recv = NodeClock::epoch;
        node->m_last_send = now;
        checkInactivity(node, true);

        // No timeout
        node->m_last_recv = now;
        node->m_last_send = now;
        checkInactivity(node, false);
    }

    connman.ClearNodes();

    // Send/receive timeouts
    {
        CNode *node = addNode();
        bumpMockTime(peer_timeout + 1s);
        // Save for later
        auto base_time = now;

        node->m_last_send = now;
        node->m_last_recv = now;

        bumpMockTime(TIMEOUT_INTERVAL);
        checkInactivity(node, false);

        bumpMockTime(1s);

        // Receive timeout
        node->m_last_recv = base_time;
        node->m_last_send = now;
        checkInactivity(node, true);

        // Send timeout
        node->m_last_recv = now;
        node->m_last_send = base_time;
        checkInactivity(node, true);

        // No timeout
        node->m_last_send = now;
        node->m_last_recv = now;
        checkInactivity(node, false);
    }

    connman.ClearNodes();

    // Stalled message timeouts
    {
        CNode *node = addNode();
        bumpMockTime(peer_timeout + 1s);

        // Save for later
        auto base_time = now;
        node->nInflightBytes = 1000;

        node->m_last_msg_start = now;
        node->m_last_recv = now;
        node->m_last_send = now;
        checkInactivity(node, false);

        bumpMockTime(peer_timeout + 1s);

        node->m_last_msg_start = base_time;
        node->m_last_recv = base_time;
        node->m_last_send = now;
        // Message inflight but no data received for <peer_timeout> seconds
        checkInactivity(node, true);

        // Boundary check
        node->m_last_msg_start = base_time;
        node->m_last_recv = base_time + 1s;
        node->m_last_send = now;
        checkInactivity(node, false);

        bumpMockTime(peer_timeout);

        node->m_last_msg_start = base_time;
        node->m_last_recv = now;
        node->m_last_send = now;
        // Message inflight but not completed for <2*peer_timeout> seconds
        checkInactivity(node, true);

        // Boundary check
        node->m_last_msg_start = base_time + 1s;
        node->m_last_recv = now;
        node->m_last_send = now;
        checkInactivity(node, false);
    }

    connman.ClearNodes();

    // Handshake timeout
    {
        CNode *node = addNode();
        bumpMockTime(peer_timeout + 1s);
        node->m_last_recv = now;
        node->m_last_send = now;
        checkInactivity(node, false);

        // No handshake
        node->fSuccessfullyConnected = false;
        checkInactivity(node, true);
    }

    connman.ClearNodes();
}

namespace {
/** A P2P message header (magic + command + length + checksum) and payload */
std::vector<uint8_t> FakeP2PMessage(const std::string &command,
                                    const std::vector<uint8_t> &payload) {
    const auto &magic{Params().NetMagic()};
    std::vector<uint8_t> msg(magic.begin(), magic.end());
    std::string cmd{command};
    cmd.resize(CMessageHeader::MESSAGE_TYPE_SIZE, '\0');
    msg.insert(msg.end(), cmd.begin(), cmd.end());
    const uint64_t len = payload.size();
    for (int i = 0; i < 8; ++i) {
        msg.push_back((len >> (8 * i)) & 0xff);
    }
    const uint256 hash{Hash(payload)};
    msg.insert(msg.end(), hash.begin(), hash.begin() + 4);
    msg.insert(msg.end(), payload.begin(), payload.end());
    return msg;
}

/** An inv announcing one random transaction */
std::vector<uint8_t> FakeInvTx(FastRandomContext &rng) {
    std::vector<uint8_t> payload{1, 1, 0, 0, 0};
    const uint256 txid{rng.rand256()};
    payload.insert(payload.end(), txid.begin(), txid.end());
    return FakeP2PMessage("inv", payload);
}
} // namespace

BOOST_AUTO_TEST_CASE(p2p_zstd_session_roundtrip) {
    FastRandomContext rng{/*fDeterministic=*/true};
    for (const bool use_dict : {false, true}) {
        P2PZstdSession sender{use_dict};
        P2PZstdSession receiver{use_dict};
        std::vector<uint8_t> all_in, all_out;
        // Messages of many sizes, including empty and > the bridge chunk.
        for (size_t size : {0, 1, 24, 61, 1000, 70000, 300000}) {
            std::vector<uint8_t> in = rng.randbytes<uint8_t>(size);
            if (size > 100) {
                // Make part of it compressible.
                std::fill(in.begin(), in.begin() + size / 2, 0x42);
            }
            std::vector<uint8_t> frame;
            sender.CompressFrame(in, frame);
            std::vector<uint8_t> out;
            receiver.DecompressFrame(frame, out);
            // Each frame decodes completely on its own (ZSTD_e_flush)
            BOOST_CHECK(out == in);
            all_in.insert(all_in.end(), in.begin(), in.end());
            all_out.insert(all_out.end(), out.begin(), out.end());
        }
        BOOST_CHECK(all_out == all_in);
    }
}

BOOST_AUTO_TEST_CASE(p2p_zstd_session_warm_window_and_dict) {
    FastRandomContext rng{/*fDeterministic=*/true};
    const auto inv{FakeInvTx(rng)};
    const auto ping{FakeP2PMessage("ping", rng.randbytes<uint8_t>(8))};

    // The prebaked dictionary helps the very first small message.
    std::vector<uint8_t> plain_frame, dict_frame;
    // This fixture deliberately uses a legacy 24-byte envelope, so retain
    // its V1 coverage rather than claiming it represents native framing.
    P2PZstdSession plain{false}, dict{true, 1};
    plain.CompressFrame(ping, plain_frame);
    dict.CompressFrame(ping, dict_frame);
    BOOST_CHECK_LT(dict_frame.size(), plain_frame.size());

    // A message repeated on the same stream compresses to a back-reference.
    std::vector<uint8_t> first, second;
    P2PZstdSession session{false};
    session.CompressFrame(inv, first);
    session.CompressFrame(inv, second);
    BOOST_CHECK_LT(second.size(), first.size() / 3);

    // Both peers must use the dictionary: a plain decoder can't decode it.
    P2PZstdSession wrong{false};
    std::vector<uint8_t> out;
    std::vector<uint8_t> dict_inv;
    P2PZstdSession dict2{true, 1};
    dict2.CompressFrame(inv, dict_inv);
    bool failed{false};
    try {
        wrong.DecompressFrame(dict_inv, out);
    } catch (const std::runtime_error &) {
        failed = true;
    }
    BOOST_CHECK(failed || out != inv);
}

// The bridge feeds each read whole: however well the input compresses (here
// runs of zero, a few bytes for each 128 KiB zstd block), a step never makes
// more than its output buffer, and the steps make the whole message.
BOOST_AUTO_TEST_CASE(p2p_zstd_decode_steps_are_bounded_by_their_output) {
    FastRandomContext rng{/*fDeterministic=*/true};
    std::vector<uint8_t> in(16 << 20, 0);
    const auto noise{rng.randbytes<uint8_t>(1000)};
    std::copy(noise.begin(), noise.end(), in.begin() + (5 << 20));
    P2PZstdSession sender{true}, receiver{true};
    std::vector<uint8_t> wire;
    sender.CompressFrame(in, wire);
    BOOST_CHECK_LT(wire.size(), in.size() / 1000);

    std::vector<uint8_t> buf(ZSTD_DStreamOutSize());
    std::vector<uint8_t> out;
    ZSTD_inBuffer input{wire.data(), wire.size(), 0};
    size_t steps{0};
    bool done{false};
    while (!done) {
        size_t produced{0};
        done = receiver.DecompressStep(input, buf, produced);
        BOOST_REQUIRE_LE(produced, buf.size());
        out.insert(out.end(), buf.begin(), buf.begin() + produced);
        ++steps;
    }
    BOOST_CHECK(out == in);
    BOOST_CHECK_EQUAL(input.pos, input.size);
    BOOST_CHECK_GE(steps, in.size() / buf.size());
}

BOOST_AUTO_TEST_CASE(p2p_zstd_session_rejects_garbage) {
    P2PZstdSession session{true};
    std::vector<uint8_t> out;
    const std::vector<uint8_t> garbage{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01};
    BOOST_CHECK_THROW(session.DecompressFrame(garbage, out),
                      std::runtime_error);
}

BOOST_AUTO_TEST_CASE(p2p_zstd_dict_is_stable) {
    // Changing the v1 dictionary breaks interoperability; see
    // contrib/devtools/gen-p2p-zstd-dict.py.
    BOOST_CHECK_EQUAL(sizeof(P2P_ZSTD_DICT_V1), 9586U);
    CSHA256 hasher;
    hasher.Write(P2P_ZSTD_DICT_V1, sizeof(P2P_ZSTD_DICT_V1));
    uint8_t digest[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    BOOST_CHECK_EQUAL(HexStr(digest), P2P_ZSTD_DICT_V1_SHA256);
}

BOOST_AUTO_TEST_CASE(p2p_zstd_v2_dict_is_stable) {
    BOOST_CHECK_EQUAL(P2P_ZSTD_DICT_VERSION, 2U);
    BOOST_CHECK_THROW(P2PZstdSession(true, 99), std::invalid_argument);
    const auto bytes{GetP2PZstdDictionaryBytes()};
    BOOST_CHECK(bytes.data() == P2P_ZSTD_DICT_V2);
    BOOST_CHECK_EQUAL(bytes.size(), 8076U);
    BOOST_CHECK_EQUAL(P2P_ZSTD_DICT_V2_SHA256,
                      "15b846b0cc57bfbd0aa14bcd3f0cc505754735e8bab63ad6b3e402302c17ca1a");
    CSHA256 hasher;
    hasher.Write(bytes.data(), bytes.size());
    uint8_t digest[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    BOOST_CHECK_EQUAL(HexStr(digest), P2P_ZSTD_DICT_V2_SHA256);
    // The selected dictionary must be the native version, not V1's envelope
    // templates. Existing V1 digest coverage remains independently above.
    BOOST_CHECK(bytes.size() != sizeof(P2P_ZSTD_DICT_V1));
}

BOOST_AUTO_TEST_CASE(p2p_websocket_negotiation) {
    using C = P2PWebSocketCompression;
    auto check = [](std::string_view offer, bool deflate,
                    const std::string &token, C mode) {
        const auto [selected, compression] =
            p2pws::NegotiateP2PCompression(offer, deflate);
        BOOST_CHECK_EQUAL(selected, token);
        BOOST_CHECK(compression == mode);
    };
    check("p2p-zstd-v1, p2p-zstd", false, "p2p-zstd-v1", C::ZSTD_DICT);
    check("p2p-zstd,p2p-zstd-v1", false, "p2p-zstd-v1", C::ZSTD_DICT);
    check(" p2p-zstd ", true, "p2p-zstd", C::ZSTD);
    check("chat, superchat", true, "", C::PERMESSAGE_DEFLATE);
    check("", false, "", C::NONE);
    check("p2p-zstd-v10", false, "", C::NONE);

    BOOST_CHECK(p2pws::CompressionFromSelectedProtocol("p2p-zstd-v1", false) ==
                C::ZSTD_DICT);
    BOOST_CHECK(p2pws::CompressionFromSelectedProtocol("", true) ==
                C::PERMESSAGE_DEFLATE);
    BOOST_CHECK_EQUAL(P2PWebSocketCompressionName(C::ZSTD_DICT), "p2p-zstd-v1");

    BOOST_CHECK_EQUAL(WebSocketFrameHeaderSize(125, false), 2U);
    BOOST_CHECK_EQUAL(WebSocketFrameHeaderSize(126, false), 4U);
    BOOST_CHECK_EQUAL(WebSocketFrameHeaderSize(65536, true), 14U);
}

BOOST_AUTO_TEST_CASE(seed_node_service) {
    // A seed name with no seeder records is the node it names, dialed over
    // WebSocket on the network's port unless the name gives one.
    const auto seed{SeedNodeService("Testnet.Lotus.net", 11605)};
    BOOST_REQUIRE(seed);
    BOOST_CHECK(seed->IsDialableWSS());
    BOOST_CHECK(seed->IsRoutable());
    BOOST_CHECK_EQUAL(WebSocketURLForAddress(*seed),
                      "wss://testnet.lotus.net:11605/p2p/ws");
    const auto ported{SeedNodeService("localhost:20001", 11605)};
    BOOST_REQUIRE(ported);
    BOOST_CHECK_EQUAL(ported->ToStringAddrPort(), "localhost:20001");

    for (const char *bad : {"", "a b", "node.example.com:99999", "x.y/z"}) {
        BOOST_CHECK_MESSAGE(!SeedNodeService(bad, 11605), bad);
    }

    // A seed given as an address is the node at that address, by the same
    // rule, when the address book can keep it.
    const auto literal{SeedNodeService("1.2.3.4:20001", 11605)};
    BOOST_REQUIRE(literal);
    BOOST_CHECK(literal->IsIPv4());
    BOOST_CHECK_EQUAL(literal->ToStringAddrPort(), "1.2.3.4:20001");
    const auto literal6{SeedNodeService("[2a00:1450::7]", 11605)};
    BOOST_REQUIRE(literal6);
    BOOST_CHECK(literal6->IsIPv6());
    BOOST_CHECK_EQUAL(literal6->GetPort(), 11605);
    // One it can't keep (loopback, a private network) stays an address
    // fetch.
    for (const char *unkept : {"127.0.0.1:20001", "10.0.0.1", "[::1]:20001"}) {
        BOOST_CHECK_MESSAGE(!SeedNodeService(unkept, 11605), unkept);
    }
}

BOOST_AUTO_TEST_CASE(net_wss_address) {
    CNetAddr addr;
    BOOST_CHECK(addr.SetWSSDomain("Node.Example.COM"));
    BOOST_CHECK(addr.IsWSS());
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsRoutable());
    BOOST_CHECK(!addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.GetNetClass(), NET_WSS);
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "node.example.com");
    BOOST_CHECK_EQUAL(GetNetworkName(NET_WSS), "wss");
    BOOST_CHECK_EQUAL(ParseNetwork("wss"), NET_WSS);
    const CService service{addr, 443};
    BOOST_CHECK_EQUAL(service.ToStringAddrPort(), "node.example.com:443");
    BOOST_CHECK_EQUAL(WebSocketURLForAddress(service),
                      "wss://node.example.com:443/p2p/ws");

    for (const char *bad : {"", "-a.com", "a-.com", "a..com", ".a.com",
                            "a.com.", "a_b.com", "a b", "x.y/z"}) {
        BOOST_CHECK_MESSAGE(!CNetAddr{}.SetWSSDomain(bad), bad);
    }
    BOOST_CHECK(!CNetAddr{}.SetWSSDomain(std::string(64, 'a') + ".com"));
    BOOST_CHECK(CNetAddr{}.SetWSSDomain(std::string(63, 'a') + ".com"));
    BOOST_CHECK(!CNetAddr{}.SetWSSDomain(std::string(254, 'a')));

    // ADDRv2 round trip with BIP155 network id 0x10: version 1, name only
    // (the default path is never written out)
    BOOST_CHECK_EQUAL(addr.GetWSSVersion(), WSS_ADDR_V1);
    BOOST_CHECK(addr.IsDialableWSS());
    BOOST_CHECK_EQUAL(addr.GetWSSHost(), "node.example.com");
    BOOST_CHECK_EQUAL(addr.GetWSSPath(), "/p2p/ws");
    DataStream s{};
    ParamsStream ps{CAddress::V2_NETWORK, s};
    ps << addr;
    BOOST_CHECK_EQUAL(HexStr(s),
                      "101101" + HexStr(std::string{"node.example.com"}));
    CNetAddr decoded;
    ps >> decoded;
    BOOST_CHECK(decoded == addr);
    CNetAddr explicit_default;
    BOOST_CHECK(explicit_default.SetWSSDomain("node.example.com", "/p2p/ws"));
    BOOST_CHECK(explicit_default == addr);

    // With a path
    CNetAddr with_path;
    BOOST_CHECK(with_path.SetWSSDomain("Node.Example.com", "/Lotus/p2p"));
    BOOST_CHECK(with_path != addr);
    BOOST_CHECK_EQUAL(with_path.ToStringAddr(), "node.example.com");
    BOOST_CHECK_EQUAL(with_path.GetWSSPath(), "/Lotus/p2p");
    BOOST_CHECK(with_path.GetGroup({}) == addr.GetGroup({}));
    BOOST_CHECK_EQUAL(WebSocketURLForAddress(CService{with_path, 8443}),
                      "wss://node.example.com:8443/Lotus/p2p");
    s.clear();
    ps << with_path;
    BOOST_CHECK_EQUAL(HexStr(s), "101b01" + HexStr(std::string{
                                                "node.example.com/Lotus/p2p"}));
    ps >> decoded;
    BOOST_CHECK(decoded == with_path);
    for (const char *bad :
         {"/", "p2p", "/a/", "/a?b", "/a#b", "/a%20", "/a b"}) {
        BOOST_CHECK_MESSAGE(!CNetAddr{}.SetWSSDomain("a.com", bad), bad);
    }
    BOOST_CHECK(!CNetAddr{}.SetWSSDomain("a.com", "/" + std::string(255, 'a')));
    BOOST_CHECK(CNetAddr{}.SetWSSDomain("a.com", "/" + std::string(254, 'a')));

    // A later version is kept and relayed as is, but never dialed, and all
    // such addresses share one addrman group.
    for (const std::string body : {"", "anything \x01\xff at all"}) {
        const std::vector<uint8_t> payload{[&] {
            std::vector<uint8_t> v{0x02};
            v.insert(v.end(), body.begin(), body.end());
            return v;
        }()};
        DataStream later{};
        ParamsStream pl{CAddress::V2_NETWORK, later};
        pl << uint8_t{0x10} << payload;
        const std::string wire{HexStr(later)};
        CNetAddr opaque;
        pl >> opaque;
        BOOST_CHECK(opaque.IsWSS());
        BOOST_CHECK(opaque.IsValid());
        BOOST_CHECK_EQUAL(opaque.GetWSSVersion(), 2);
        BOOST_CHECK(!opaque.IsDialableWSS());
        BOOST_CHECK_EQUAL(opaque.GetWSSPath(), "");
        BOOST_CHECK(opaque.ToStringAddr().starts_with("wss-v2-"));
        BOOST_CHECK(opaque.GetGroup({}) == std::vector<uint8_t>({NET_WSS, 2}));
        pl << opaque;
        BOOST_CHECK_EQUAL(HexStr(later), wire);
    }

    // ADDRv1 cannot carry names: serialized as all-zeros (and never relayed
    // to ADDRv1 peers, see IsAddrV1Compatible).
    DataStream s1{};
    ParamsStream ps1{CAddress::V1_NETWORK, s1};
    ps1 << addr;
    BOOST_CHECK_EQUAL(HexStr(s1), std::string(32, '0'));

    // Malformed payloads (and bad sizes) from peers are ignored, not fatal:
    // a bad name, a bad or explicit default path, the reserved version 0 and
    // an empty payload.
    for (const std::string &hex :
         {std::string{"100501"} + HexStr(std::string{"a b."}),
          std::string{"100a01"} + HexStr(std::string{"a.com/p?q"}),
          std::string{"100d01"} + HexStr(std::string{"a.com/p2p/ws"}),
          std::string{"100700"} + HexStr(std::string{"a.com/"}),
          std::string{"1000"}}) {
        DataStream bad{ParseHex(hex)};
        ParamsStream pbad{CAddress::V2_NETWORK, bad};
        CNetAddr out;
        pbad >> out;
        BOOST_CHECK(!out.IsValid());
        BOOST_CHECK(bad.empty());
    }
}

BOOST_AUTO_TEST_CASE(p2p_v2_transport) {
    const Config &config{GetConfig()};
    P2PV2TransportSerializer ser;
    const auto header_for = [&](const std::string &type, size_t size) {
        CSerializedNetMsg msg;
        msg.m_type = type;
        msg.data.assign(size, 0x07);
        std::vector<uint8_t> header;
        ser.prepareForTransport(config, msg, header);
        return header;
    };
    // Known type: length, then a 1-byte id; no magic, no checksum.
    const auto ping{header_for(NetMsgType::PING, 8)};
    BOOST_REQUIRE_EQUAL(ping.size(), 9U);
    BOOST_CHECK_EQUAL(ReadLE64(ping.data()), 9U);
    BOOST_CHECK_EQUAL(ping[8], *GetP2PV2MessageId(NetMsgType::PING));
    // Type without an id: 0, its length and name.
    const auto other{header_for("custommsg", 3)};
    BOOST_CHECK_EQUAL(ReadLE64(other.data()), 2U + 9U + 3U);
    BOOST_CHECK_EQUAL(other[8], 0);
    BOOST_CHECK_EQUAL(other[9], 9);
    // Ids are fixed: these never change.
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::VERSION), 1);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::AVAPROOFSREQ), 41);
    BOOST_CHECK(!GetP2PV2MessageType(0));
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::SENDINVSHORT), 58);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(58), NetMsgType::SENDINVSHORT);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::INVSHORT), 59);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(59), NetMsgType::INVSHORT);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::NETSIZE), 60);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(60), NetMsgType::NETSIZE);
    BOOST_CHECK(!GetP2PV2MessageType(61));
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::AVATREASURY), 42);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(42), NetMsgType::AVATREASURY);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::AVABATCH), 43);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(43), NetMsgType::AVABATCH);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::MINEDHEADER), 44);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(44), NetMsgType::MINEDHEADER);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::SEALEDHEADER), 45);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(45), NetMsgType::SEALEDHEADER);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::SEALEDBLOCK), 46);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(46), NetMsgType::SEALEDBLOCK);
    BOOST_CHECK(!GetP2PV2MessageType(47));
    BOOST_CHECK(!GetP2PV2MessageType(48));
    BOOST_CHECK(!GetP2PV2MessageType(49));
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::GETSHORTTX), 50);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(50), NetMsgType::GETSHORTTX);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::SHORTTX), 51);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(51), NetMsgType::SHORTTX);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::GETUTXOROOTS), 52);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(52), NetMsgType::GETUTXOROOTS);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::UTXOROOTS), 53);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(53), NetMsgType::UTXOROOTS);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::GETUTXOSHARD), 54);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(54), NetMsgType::GETUTXOSHARD);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::UTXOSHARD), 55);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(55), NetMsgType::UTXOSHARD);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::GETBLOCKUNDO), 56);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(56), NetMsgType::GETBLOCKUNDO);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageId(NetMsgType::BLOCKUNDO), 57);
    BOOST_CHECK_EQUAL(*GetP2PV2MessageType(57), NetMsgType::BLOCKUNDO);


    // Deserialize one byte at a time.
    const auto parse = [&](const std::vector<uint8_t> &bytes,
                           bool &reject) -> std::optional<CNetMessage> {
        P2PV2TransportDeserializer des{config, /*node_id=*/0};
        for (size_t i = 0; i < bytes.size(); ++i) {
            Span<const uint8_t> b{bytes.data() + i, 1};
            if (des.Read(config, b) < 0) {
                return std::nullopt;
            }
            if (des.Complete()) {
                BOOST_CHECK_EQUAL(i, bytes.size() - 1);
                return des.GetMessage(NodeClock::time_point{}, reject);
            }
        }
        return std::nullopt;
    };
    bool reject{false};
    auto with_payload = [](std::vector<uint8_t> h, size_t n) {
        h.insert(h.end(), n, 0x07);
        return h;
    };
    auto msg{parse(with_payload(ping, 8), reject)};
    BOOST_REQUIRE(msg);
    BOOST_CHECK(!reject);
    BOOST_CHECK_EQUAL(msg->m_type, NetMsgType::PING);
    BOOST_CHECK_EQUAL(msg->m_message_size, 8U);
    BOOST_CHECK_EQUAL(msg->m_raw_message_size, 17U);
    msg = parse(with_payload(other, 3), reject);
    BOOST_REQUIRE(msg);
    BOOST_CHECK_EQUAL(msg->m_type, "custommsg");
    BOOST_CHECK_EQUAL(msg->m_message_size, 3U);
    // An id-only message (verack) completes with no payload.
    msg = parse(header_for(NetMsgType::VERACK, 0), reject);
    BOOST_REQUIRE(msg);
    BOOST_CHECK_EQUAL(msg->m_type, NetMsgType::VERACK);
    BOOST_CHECK_EQUAL(msg->m_message_size, 0U);
    // Unassigned id or unprintable name: rejected message.
    msg = parse({2, 0, 0, 0, 0, 0, 0, 0, 200, 0x01}, reject);
    BOOST_REQUIRE(msg);
    BOOST_CHECK(reject);
    msg = parse({3, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01}, reject);
    BOOST_REQUIRE(msg);
    BOOST_CHECK(reject);
    // Empty, oversized, a type longer than its message, a long name: the
    // stream is invalid.
    BOOST_CHECK(!parse({0, 0, 0, 0, 0, 0, 0, 0}, reject));
    BOOST_CHECK(!parse({0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0, 16, 0}, reject));
    // A length above 2^32 is the length it says, not its low 32 bits.
    BOOST_CHECK(!parse({9, 0, 0, 0, 1, 0, 0, 0, 16, 0}, reject));
    BOOST_CHECK(!parse(
        {2, 0, 0, 0, 0, 0, 0, 0, 0, 5, 'a', 'b', 'c', 'd', 'e'}, reject));
    BOOST_CHECK(!parse({20, 0, 0, 0, 0, 0, 0, 0, 0, 13}, reject));
}

BOOST_AUTO_TEST_CASE(p2p_websocket_url_parsing) {
    auto url{ParseWebSocketURL("wss://Node.example.com/p2p/ws")};
    BOOST_REQUIRE(url);
    BOOST_CHECK(url->tls);
    BOOST_CHECK_EQUAL(url->host, "Node.example.com");
    BOOST_CHECK_EQUAL(url->port, 443);
    BOOST_CHECK_EQUAL(url->authority, "Node.example.com:443");
    BOOST_CHECK_EQUAL(url->target, "/p2p/ws");

    url = ParseWebSocketURL("ws://127.0.0.1:18443");
    BOOST_REQUIRE(url);
    BOOST_CHECK(!url->tls);
    BOOST_CHECK_EQUAL(url->port, 18443);
    BOOST_CHECK_EQUAL(url->target, "/p2p/ws");

    url = ParseWebSocketURL("wss://[::1]:8443/custom?x=1");
    BOOST_REQUIRE(url);
    BOOST_CHECK_EQUAL(url->host, "::1");
    BOOST_CHECK_EQUAL(url->authority, "[::1]:8443");
    BOOST_CHECK_EQUAL(url->target, "/custom?x=1");

    for (const char *bad : {"http://a.com", "wss://", "wss://:443",
                            "ws://a.com:99999", "a.com"}) {
        BOOST_CHECK_MESSAGE(!ParseWebSocketURL(bad), bad);
    }
    // A key pin in the fragment
    const std::vector<unsigned char> key(32, 0xab);
    const std::string pin{EncodeSpkiPin(key)};
    BOOST_CHECK_EQUAL(pin.size(), 43U); // unpadded base64url
    BOOST_CHECK(pin.find_first_of("+/=") == std::string::npos);
    url = ParseWebSocketURL("wss://host/p2p/ws#spki=" + pin);
    BOOST_REQUIRE(url);
    BOOST_CHECK(url->spki_pin == key);
    BOOST_CHECK_EQUAL(url->target, "/p2p/ws");
    // Standard base64 with padding is accepted as well
    BOOST_CHECK(DecodeSpkiPin(EncodeBase64(key)) == key);
    for (const char *bad :
         {"wss://host/p2p/ws#spki=", "wss://host/p2p/ws#spki=AAAA",
          "wss://host/p2p/ws#other=x"}) {
        BOOST_CHECK_MESSAGE(!ParseWebSocketURL(bad), bad);
    }

    // An upgrade token leaves the request target and is never logged
    url = ParseWebSocketURL("wss://host/a/b?x=1&token=Ab-9_.~&y=2#spki=" + pin);
    BOOST_REQUIRE(url);
    BOOST_CHECK_EQUAL(url->token, "Ab-9_.~");
    BOOST_CHECK_EQUAL(url->target, "/a/b?x=1&y=2");
    url = ParseWebSocketURL("ws://host/p?token=t");
    BOOST_REQUIRE(url);
    BOOST_CHECK_EQUAL(url->target, "/p");
    BOOST_CHECK(!ParseWebSocketURL("wss://host/p?token="));
    BOOST_CHECK(!ParseWebSocketURL("wss://host/p?token=a%20b"));
    BOOST_CHECK_EQUAL(RedactWebSocketURL("wss://h/p?a=1&token=secret#spki=x"),
                      "wss://h/p?a=1&token=***#spki=x");
    BOOST_CHECK_EQUAL(RedactWebSocketURL("wss://h/p?xtoken=keep"),
                      "wss://h/p?xtoken=keep");

    BOOST_CHECK(IsWebSocketURL("wss://a"));
    BOOST_CHECK(IsWebSocketURL("ws://a"));
    BOOST_CHECK(!IsWebSocketURL("1.2.3.4:8333"));
}

namespace {
/** A Sock that holds received data and a pending write in user space */
class BufferedSock final : public Sock {
public:
    BufferedSock(SOCKET s, std::string data, Event pending)
        : Sock{s}, m_data{std::move(data)}, m_pending{pending} {}
    bool HasBufferedRecv() const override { return !m_data.empty(); }
    Event PendingEvents() const override { return m_pending; }
    bool FlushPending() const override {
        ++m_flushes;
        m_pending = 0;
        return true;
    }
    ssize_t Recv(void *buf, size_t len, int) const override {
        const size_t n{std::min(len, m_data.size())};
        if (n == 0) {
            errno = EAGAIN;
            return -1;
        }
        std::memcpy(buf, m_data.data(), n);
        m_data.erase(0, n);
        return n;
    }
    mutable std::string m_data;
    mutable Event m_pending;
    mutable int m_flushes{0};
};
} // namespace

BOOST_AUTO_TEST_CASE(sock_buffered_data_hooks) {
    int sv[2];
    BOOST_REQUIRE_EQUAL(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    const Config &config{m_node.chainman->GetConfig()};
    ConnmanTestMsg connman{config, 0x1337, 0x1337, *m_node.addrman};
    const std::string garbage(100, 'x');
    auto sock{
        std::make_shared<BufferedSock>(SOCKET(sv[0]), garbage, Sock::SEND)};
    CNode *node = new CNode{/*id=*/0,
                            sock,
                            CAddress{},
                            /*nKeyedNetGroupIn=*/0,
                            /*nLocalHostNonceIn=*/0,
                            /*nLocalExtraEntropyIn=*/0,
                            CAddress{},
                            /*addrNameIn=*/"",
                            ConnectionType::INBOUND,
                            /*inbound_onion=*/false};
    connman.AddTestNode(*node);

    // Nothing queued by CConnman and receiving paused: the socket is still
    // polled for SEND because its implementation has a pending write.
    node->fPauseRecv = true;
    std::vector<CNode *> nodes{node};
    auto events{connman.GenerateWaitSocketsForTest(nodes)};
    BOOST_REQUIRE_EQUAL(events.size(), 1U);
    BOOST_CHECK_EQUAL(events.begin()->second.requested, Sock::SEND);

    // Buffered data is received although the OS socket (sv[1] never writes)
    // is not readable, and the pending write is flushed once writable.
    node->fPauseRecv = false;
    const uint64_t before{connman.GetTotalBytesRecv()};
    connman.SocketHandlerForTest();
    BOOST_CHECK_EQUAL(connman.GetTotalBytesRecv() - before, garbage.size());
    BOOST_CHECK_EQUAL(sock->m_flushes, 1);
    BOOST_CHECK(sock->m_data.empty());

    connman.ClearTestNodes();
    close(sv[1]);
}

BOOST_AUTO_TEST_CASE(block_message_cache) {
    FastRandomContext rng{true};
    auto payload = [&](size_t size) { return rng.randbytes<uint8_t>(size); };
    const BlockHash a{rng.rand256()}, b{rng.rand256()}, c{rng.rand256()};
    BlockMessageCache cache{250000, 2};
    BOOST_CHECK(cache.Enabled());
    BOOST_CHECK(!cache.Get(a));
    const auto data_a{payload(100000)};
    const auto put{cache.Put(a, std::vector<uint8_t>{data_a})};
    BOOST_CHECK(*put.data == data_a);
    // The checksum is the start of the payload's double SHA256.
    const uint256 sum{Hash(data_a)};
    BOOST_CHECK(
        std::equal(put.checksum.begin(), put.checksum.end(), sum.begin()));
    const auto got{cache.Get(a)};
    BOOST_REQUIRE(got);
    BOOST_CHECK(got->data == put.data);
    BOOST_CHECK(got->checksum == put.checksum);
    // A second Put of the same block keeps the first copy.
    BOOST_CHECK(cache.Put(a, payload(100000)).data == put.data);
    // Byte bound: b fits beside a, c (100000) evicts the least recently
    // used.
    cache.Put(b, payload(100000));
    BOOST_CHECK(cache.Get(a)); // a is now the most recently used
    cache.Put(c, payload(100000));
    BOOST_CHECK(cache.Get(a));
    BOOST_CHECK(!cache.Get(b));
    BOOST_CHECK(cache.Get(c));
    auto stats{cache.GetStats()};
    BOOST_CHECK_EQUAL(stats.entries, 2U);
    BOOST_CHECK_LE(stats.bytes, 250000U);
    // Larger than the whole budget: returned, not kept.
    const BlockHash big{rng.rand256()};
    BOOST_CHECK_EQUAL(cache.Put(big, payload(300000)).data->size(), 300000U);
    BOOST_CHECK(!cache.Get(big));
    BOOST_CHECK(!BlockMessageCache{0}.Enabled());
    // Entry bound.
    BlockMessageCache one{1 << 20, 1};
    one.Put(a, payload(10));
    one.Put(b, payload(10));
    BOOST_CHECK(!one.Get(a));
    BOOST_CHECK(one.Get(b));
    BOOST_CHECK_EQUAL(one.GetStats().entries, 1U);
}

BOOST_AUTO_TEST_CASE(p2p_v2_header_counts_a_shared_payload) {
    // Copy() moves the payload into a shared buffer and leaves the copy's own
    // vector empty, so the frame length has to come from the shared payload.
    const std::vector<uint8_t> payload(100, 0x42);
    CSerializedNetMsg msg;
    msg.m_type = NetMsgType::TX;
    msg.data = payload;
    CSerializedNetMsg copy{msg.Copy()};
    BOOST_REQUIRE(copy.data.empty());
    BOOST_REQUIRE_EQUAL(copy.PayloadSize(), payload.size());

    const Config &config{GetConfig()};
    P2PV2TransportSerializer ser;
    std::vector<uint8_t> direct;
    ser.prepareForTransport(config, msg, direct);
    std::vector<uint8_t> shared;
    ser.prepareForTransport(config, copy, shared);
    BOOST_CHECK(direct == shared);
    BOOST_CHECK_EQUAL(ReadLE64(shared.data()),
                      shared.size() - 8 + payload.size());
}

BOOST_AUTO_TEST_CASE(precomputed_checksum_is_used) {
    const Config &config{GetConfig()};
    V1TransportSerializer serializer;
    CSerializedNetMsg msg;
    msg.m_type = NetMsgType::BLOCK;
    msg.data = {1, 2, 3, 4, 5};
    std::vector<uint8_t> computed, given;
    serializer.prepareForTransport(config, msg, computed);
    const uint256 sum{Hash(msg.data)};
    BOOST_CHECK(
        std::equal(computed.begin() + CMessageHeader::CHECKSUM_OFFSET,
                   computed.begin() + CMessageHeader::HEADER_SIZE,
                   sum.begin()));
    msg.m_checksum = {9, 8, 7, 6};
    serializer.prepareForTransport(config, msg, given);
    BOOST_CHECK_EQUAL(given.size(), CMessageHeader::HEADER_SIZE);
    BOOST_CHECK(
        std::equal(given.begin(),
                   given.begin() + CMessageHeader::CHECKSUM_OFFSET,
                   computed.begin()));
    BOOST_CHECK_EQUAL(given[CMessageHeader::CHECKSUM_OFFSET], 9);
    BOOST_CHECK_EQUAL(given[CMessageHeader::CHECKSUM_OFFSET + 3], 6);
    CSerializedNetMsg copy1 = msg.Copy();
    CSerializedNetMsg copy2 = msg.Copy();
    BOOST_CHECK(copy1.m_checksum == msg.m_checksum);
    BOOST_CHECK(copy1.shared_data != nullptr);
    BOOST_CHECK_EQUAL(copy1.PayloadData(), copy2.PayloadData());
    BOOST_CHECK_EQUAL(copy1.PayloadSize(), msg.data.size());
}

namespace {
/**
 * A user-space transport whose Send() fails with EAGAIN while blocked and
 * that signals "can send again" by making its descriptor readable, like
 * the WebTransport peer socket.
 */
class TransportBlockedSock final : public Sock {
public:
    explicit TransportBlockedSock(SOCKET s) : Sock{s} {}
    ssize_t Send(const void *, size_t len, int) const override {
        ++m_send_calls;
        if (m_blocked) {
            errno = EAGAIN;
            return -1;
        }
        m_sent += len;
        return len;
    }
    ssize_t Recv(void *buf, size_t len, int) const override {
        Drain();
        errno = EAGAIN;
        return -1;
    }
    bool SendBlockedByTransport() const override { return m_blocked; }
    Event PendingEvents() const override { return m_blocked ? RECV : 0; }
    bool FlushPending() const override {
        Drain();
        return true;
    }
    void Drain() const {
        uint8_t b[64];
        while (::recv(m_socket, b, sizeof(b), MSG_DONTWAIT) > 0) {
        }
    }
    mutable std::atomic<bool> m_blocked{true};
    mutable std::atomic<int> m_send_calls{0};
    mutable std::atomic<size_t> m_sent{0};
};
} // namespace

BOOST_AUTO_TEST_CASE(sock_send_blocked_by_transport) {
    int sv[2];
    BOOST_REQUIRE_EQUAL(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    const Config &config{m_node.chainman->GetConfig()};
    ConnmanTestMsg connman{config, 0x1337, 0x1337, *m_node.addrman};
    auto sock{std::make_shared<TransportBlockedSock>(SOCKET(sv[0]))};
    CNode *node = new CNode{/*id=*/0,
                            sock,
                            CAddress{},
                            /*nKeyedNetGroupIn=*/0,
                            /*nLocalHostNonceIn=*/0,
                            /*nLocalExtraEntropyIn=*/0,
                            CAddress{},
                            /*addrNameIn=*/"",
                            ConnectionType::INBOUND,
                            /*inbound_onion=*/false};
    connman.AddTestNode(*node);
    std::vector<CNode *> nodes{node};

    // The optimistic send in PushMessage() is refused: the message stays
    // queued.
    connman.PushMessage(node, NetMsg::Make(NetMsgType::PING, uint64_t{42}));
    BOOST_CHECK(WITH_LOCK(node->cs_vSend, return !node->vSendMsg.empty()));
    const int after_push{sock->m_send_calls};
    BOOST_CHECK_LE(after_push, 1);

    // While blocked the socket is waited on for RECV, not SEND (whose
    // descriptor is writable, so polling it would spin).
    auto events{connman.GenerateWaitSocketsForTest(nodes)};
    BOOST_REQUIRE_EQUAL(events.size(), 1U);
    BOOST_CHECK_EQUAL(events.begin()->second.requested, Sock::RECV);

    // Nothing readable for 200 ms: the handler waits out its timeouts and
    // does not retry Send() in a loop.
    const auto start{SteadyClock::now()};
    int loops{0};
    while (SteadyClock::now() - start < 200ms) {
        connman.SocketHandlerForTest();
        ++loops;
    }
    BOOST_CHECK_GE(loops, 2);
    BOOST_CHECK_LE(sock->m_send_calls - after_push, 1);
    BOOST_CHECK(WITH_LOCK(node->cs_vSend, return !node->vSendMsg.empty()));

    // The transport takes data again and says so through its descriptor:
    // the queue drains on the next pass, even with receiving paused.
    node->fPauseRecv = true;
    sock->m_blocked = false;
    const uint8_t token{1};
    BOOST_REQUIRE_EQUAL(::send(sv[1], &token, 1, 0), 1);
    connman.SocketHandlerForTest();
    BOOST_CHECK(WITH_LOCK(node->cs_vSend, return node->vSendMsg.empty()));
    BOOST_CHECK_GT(sock->m_sent.load(), 0U);

    connman.ClearTestNodes();
    close(sv[1]);
}

// With a margin set, inbound connections may exceed outbound ones by at most
// that many: more are refused, and while there are more after outbound peers
// leave, inbound ones are evicted by the ordinary rules.
BOOST_AUTO_TEST_CASE(inbound_is_bounded_by_outbound_plus_a_margin) {
    const Config &config{m_node.chainman->GetConfig()};
    ConnmanTestMsg connman{config, 0x1337, 0x1337, *m_node.addrman};
    CConnman::Options options;
    options.nMaxConnections = 500;
    options.m_max_outbound_full_relay = 248;
    options.m_max_outbound_block_relay = 2;
    options.m_inbound_over_outbound = 64;
    connman.Init(options);

    constexpr int OUTBOUND{3};
    std::vector<CNode *> outbound;
    for (int i{0}; i < OUTBOUND; ++i) {
        outbound.push_back(new CNode{/*id=*/1000 + i, /*sock=*/nullptr,
                                     CAddress{}, /*nKeyedNetGroupIn=*/0,
                                     /*nLocalHostNonceIn=*/0,
                                     /*nLocalExtraEntropyIn=*/0, CAddress{},
                                     /*addrNameIn=*/"",
                                     ConnectionType::OUTBOUND_FULL_RELAY,
                                     /*inbound_onion=*/false});
        connman.AddTestNode(*outbound.back());
    }
    const auto accept{[&](int i) {
        CAddress addr{CService{CNetAddr{in_addr{htonl(0x0b000000 + uint32_t(i) * 0x10000)}},
                               uint16_t(20000 + i)},
                      NODE_NONE};
        connman.AcceptForTest(std::make_unique<StaticContentsSock>(""), addr);
    }};
    for (int i{0}; i < 100; ++i) accept(i);
    BOOST_CHECK_EQUAL(connman.CountLiveForTest(/*inbound=*/true), OUTBOUND + 64);
    // At the margin, nothing is evicted.
    connman.EvictInboundOverOutboundForTest();
    BOOST_CHECK_EQUAL(connman.CountLiveForTest(/*inbound=*/true), OUTBOUND + 64);

    // Two outbound peers go: two inbound ones follow, one per pass.
    outbound[0]->fDisconnect = true;
    outbound[1]->fDisconnect = true;
    for (int pass{0}; pass < 10; ++pass) connman.EvictInboundOverOutboundForTest();
    BOOST_CHECK_EQUAL(connman.CountLiveForTest(/*inbound=*/true), 1 + 64);
    // And a new inbound connection is refused.
    accept(200);
    BOOST_CHECK_EQUAL(connman.CountLiveForTest(/*inbound=*/true), 1 + 64);

    connman.ClearTestNodes();
}

namespace {
//! A block message payload of payload_bytes that names this block.
std::vector<uint8_t> BlockReplyPayload(const CBlockHeader &header,
                                       size_t payload_bytes) {
    DataStream ss{};
    ss << header;
    std::vector<uint8_t> out(UCharCast(ss.data()),
                             UCharCast(ss.data()) + ss.size());
    out.resize(payload_bytes, 0x00);
    return out;
}

std::vector<uint8_t> GetDataPayload(const std::vector<CInv> &invs) {
    DataStream ss{};
    ss << invs;
    return {UCharCast(ss.data()), UCharCast(ss.data()) + ss.size()};
}
} // namespace

namespace {
//! A getshorttx payload asking for n short ids.
std::vector<uint8_t> GetShortTxPayload(size_t n) {
    lotus::v2::net::ShortTxRequest req;
    for (size_t i = 0; i < n; ++i) {
        req.short_ids.push_back(i + 1);
    }
    DataStream ss{};
    ss << req;
    return {UCharCast(ss.data()), UCharCast(ss.data()) + ss.size()};
}

//! A 32-byte payload naming this block (getblockundo; the start of a
//! blockundo reply).
std::vector<uint8_t> BlockIdPayload(const uint256 &id, size_t payload_bytes) {
    std::vector<uint8_t> out(id.begin(), id.end());
    out.resize(std::max<size_t>(payload_bytes, 32), 0);
    return out;
}

CBlockHeader SizedHeader(uint64_t size, uint32_t time) {
    CBlockHeader header;
    header.nHeaderVersion = lotus::v2::kHeaderVersion;
    header.SetBlockTime(time);
    header.SetSize(size);
    return header;
}

} // namespace

// Large-block transfer design 6.3 and 8: only a reply to a request may exceed
// MAX_PROTOCOL_MESSAGE_LENGTH, and no message's bound follows a block size or
// a node setting.
BOOST_AUTO_TEST_CASE(solicited_replies_bound_large_messages) {
    const uint64_t big{MAX_PROTOCOL_MESSAGE_LENGTH + uint64_t{1}};
    SetMockTime(1'000'000);
    SolicitedReplies replies;

    // Unsolicited: the fixed bound, for every type.
    BOOST_CHECK(replies.Admits(NetMsgType::BLOCK, MAX_PROTOCOL_MESSAGE_LENGTH));
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCK, big));
    BOOST_CHECK(!replies.Admits(NetMsgType::CMPCTBLOCK, big));
    BOOST_CHECK(!replies.Admits(NetMsgType::UTXOSHARD, big));
    BOOST_CHECK(!replies.Admits(NetMsgType::TX, big));
    BOOST_CHECK_EQUAL(replies.Budget()->PayloadLimit(),
                      MAX_PROTOCOL_MESSAGE_LENGTH);

    CBlockHeader header;
    header.nHeaderVersion = lotus::v2::kHeaderVersion;
    header.SetBlockTime(1234);
    header.SetSize(3 * MAX_PROTOCOL_MESSAGE_LENGTH);
    const BlockHash hash{header.GetHash()};
    CBlockHeader other{header};
    other.SetBlockTime(5678);
    const uint64_t bound{MaxBlockReplyBytes(header.GetSize())};
    const auto deadline{GetTime<std::chrono::microseconds>() + 60s};
    // A committed size near 2^64 does not wrap the bound.
    BOOST_CHECK_EQUAL(MaxBlockReplyBytes(std::numeric_limits<uint64_t>::max()),
                      MAX_SOLICITED_PAYLOAD_LENGTH);

    const auto getdata{GetDataPayload({CInv{MSG_BLOCK, hash}})};
    const auto getcmpct{GetDataPayload({CInv{MSG_CMPCT_BLOCK, hash}})};
    const auto blocktxn{[&](uint64_t payload_bytes) {
        DataStream ss{};
        ss << hash;
        std::vector<uint8_t> payload(UCharCast(ss.data()),
                                     UCharCast(ss.data()) + ss.size());
        payload.resize(payload_bytes, 0);
        return payload;
    }};

    // A request for a block whose size is unknown admits nothing large
    // (unknown_block_size_grants_nothing_large), but counts its reply.
    replies.OnSend(NetMsgType::GETDATA, getcmpct);
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCK, big));
    BOOST_CHECK(replies.OnReceived(NetMsgType::BLOCK,
                                   BlockReplyPayload(header, 1000)));
    BOOST_CHECK_EQUAL(replies.Outstanding(), 0U);

    // Once the block is in flight, requests are bounded by its header.
    replies.SetBlockSize(uint256{hash}, header.GetSize());
    replies.OnSend(NetMsgType::GETDATA, getdata);
    BOOST_CHECK_EQUAL(replies.Budget()->PayloadLimit(), bound);
    BOOST_CHECK(replies.Admits(NetMsgType::BLOCK, bound));
    // A getdata for the block is answered by the block, not a blocktxn.
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCKTXN, big));
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCK, bound + 1));
    BOOST_CHECK(!replies.Admits(NetMsgType::TX, big));
    BOOST_CHECK(!replies.Admits(NetMsgType::UTXOSHARD, big));

    // A large block message about another block answers nothing.
    BOOST_CHECK(!replies.OnReceived(NetMsgType::BLOCK,
                                    BlockReplyPayload(other, big)));
    // A small one need not answer anything (announcements are
    // unsolicited); a compact block does not answer a getdata for the block.
    BOOST_CHECK(replies.OnReceived(NetMsgType::CMPCTBLOCK,
                                   BlockReplyPayload(other, 1000)));
    BOOST_CHECK(replies.OnReceived(NetMsgType::CMPCTBLOCK,
                                   BlockReplyPayload(header, 1000)));
    BOOST_CHECK_EQUAL(replies.Outstanding(), 1U);
    // A reply above the bound is refused.
    BOOST_CHECK(!replies.OnReceived(NetMsgType::BLOCK,
                                    BlockReplyPayload(header, bound + 1)));
    BOOST_CHECK(!replies.OnReceived(NetMsgType::BLOCKTXN, blocktxn(bound + 1)));

    // Each request admits one reply: getdata for the compact block and the
    // block, then getblocktxn, may all be answered large.
    replies.OnSend(NetMsgType::GETDATA, getcmpct);
    {
        DataStream ss{};
        ss << hash << std::vector<uint8_t>(3, 0);
        replies.OnSend(NetMsgType::GETBLOCKTXN, MakeUCharSpan(ss));
    }
    BOOST_CHECK_EQUAL(replies.Outstanding(), 3U);
    BOOST_CHECK(replies.OnReceived(NetMsgType::CMPCTBLOCK,
                                   BlockReplyPayload(header, big)));
    BOOST_CHECK(replies.OnReceived(NetMsgType::BLOCK,
                                   BlockReplyPayload(header, big)));
    BOOST_CHECK(replies.OnReceived(NetMsgType::BLOCKTXN, blocktxn(big)));
    BOOST_CHECK_EQUAL(replies.Outstanding(), 0U);
    // A fourth is not.
    BOOST_CHECK(!replies.OnReceived(NetMsgType::BLOCKTXN, blocktxn(big)));
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCK, big));
    BOOST_CHECK_EQUAL(replies.Budget()->PayloadLimit(),
                      MAX_PROTOCOL_MESSAGE_LENGTH);

    // notfound releases the grant it answers.
    replies.OnSend(NetMsgType::GETDATA, getdata);
    BOOST_CHECK(replies.OnReceived(NetMsgType::NOTFOUND, getdata));
    BOOST_CHECK_EQUAL(replies.Outstanding(), 0U);
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCK, big));
    BOOST_CHECK_EQUAL(replies.Budget()->PayloadLimit(),
                      MAX_PROTOCOL_MESSAGE_LENGTH);

    // A grant ends at its deadline.
    replies.Grant(SolicitedReplyKind::BLOCK, uint256{hash}, bound, deadline);
    SetMockTime(1'000'000 + 61);
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCK, big));
    BOOST_CHECK(!replies.OnReceived(NetMsgType::BLOCK,
                                    BlockReplyPayload(header, big)));
    replies.Expire(GetTime<std::chrono::microseconds>());
    BOOST_CHECK_EQUAL(replies.Outstanding(), 0U);
    BOOST_CHECK_EQUAL(replies.Budget()->PayloadLimit(),
                      MAX_PROTOCOL_MESSAGE_LENGTH);
    // As do the grants OnSend makes, once a download timeout is set: they
    // last one per block that may be in flight.
    replies.SetDownloadTimeout(5s);
    replies.OnSend(NetMsgType::GETDATA, getdata);
    SetMockTime(1'000'000 + 61 + 5 * MAX_BLOCKS_IN_TRANSIT_PER_PEER - 1);
    replies.Expire(GetTime<std::chrono::microseconds>());
    BOOST_CHECK_EQUAL(replies.Outstanding(), 1U);
    SetMockTime(1'000'000 + 61 + 5 * MAX_BLOCKS_IN_TRANSIT_PER_PEER);
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCK, big));
    replies.Expire(GetTime<std::chrono::microseconds>());
    BOOST_CHECK_EQUAL(replies.Outstanding(), 0U);

    // Fast-sync requests grant one reply each, bounded by the reply
    // (fast_sync_grants_follow_the_commitment), and that reply consumes it.
    replies.OnSend(NetMsgType::GETUTXOSHARD, std::vector<uint8_t>(40, 0));
    BOOST_CHECK(replies.Admits(NetMsgType::UTXOSHARD, big));
    BOOST_CHECK(
        !replies.Admits(NetMsgType::UTXOSHARD, MaxUtxoShardReplyBytes() + 1));
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCK, big));
    BOOST_CHECK(replies.OnReceived(NetMsgType::UTXOSHARD,
                                   std::vector<uint8_t>(big, 0)));
    BOOST_CHECK(!replies.Admits(NetMsgType::UTXOSHARD, big));
    BOOST_CHECK(!replies.OnReceived(NetMsgType::BLOCKUNDO,
                                    std::vector<uint8_t>(big, 0)));
    SetMockTime(1'000'000 + 200);
    replies.OnSend(NetMsgType::GETUTXOSHARD, std::vector<uint8_t>(40, 0));
    SetMockTime(1'000'000 + 200 + 5 * MAX_BLOCKS_IN_TRANSIT_PER_PEER);
    BOOST_CHECK(!replies.Admits(NetMsgType::UTXOSHARD, big));
    replies.Expire(GetTime<std::chrono::microseconds>());

    // Grants are bounded per peer and kind.
    const size_t block_cap{SolicitedReplies::MaxGrants(SolicitedReplyKind::BLOCK)};
    std::vector<CInv> many;
    for (size_t i = 0; i < block_cap + 10; ++i) {
        many.emplace_back(MSG_BLOCK, ArithToUint256(arith_uint256{i + 1}));
    }
    replies.OnSend(NetMsgType::GETDATA, GetDataPayload(many));
    BOOST_CHECK_EQUAL(replies.Outstanding(), block_cap);
    replies.OnSend(NetMsgType::GETBLOCKUNDO, BlockIdPayload(uint256::ONE, 32));
    BOOST_CHECK_EQUAL(replies.Outstanding(), block_cap + 1);
    SetMockTime(0);
}


// Final pass F1: a getshorttx grants nothing. Its ids are the peer's to
// choose (its reconciliation summary or announcements), so a grant sized by
// them let any relay peer make this node accept a 400 MB message. A shorttx
// reply is never above MAX_PROTOCOL_MESSAGE_LENGTH: its server sends several
// replies instead (SplitShortTxReply).
BOOST_AUTO_TEST_CASE(shorttx_is_never_granted) {
    const uint64_t big{MAX_PROTOCOL_MESSAGE_LENGTH + uint64_t{1}};
    SolicitedReplies replies;
    replies.OnSend(
        NetMsgType::GETSHORTTX,
        GetShortTxPayload(lotus::v2::net::ShortTxRequest::MAX_SHORT_IDS));
    BOOST_CHECK_EQUAL(replies.Outstanding(), 0U);
    BOOST_CHECK_EQUAL(replies.Budget()->PayloadLimit(),
                      MAX_PROTOCOL_MESSAGE_LENGTH);
    BOOST_CHECK(!replies.Admits(NetMsgType::SHORTTX, big));
    BOOST_CHECK(!replies.OnReceived(NetMsgType::SHORTTX,
                                    std::vector<uint8_t>(big, 0)));
}

// Final pass F1: whatever the ids, each reply the server sends is within
// the unsolicited bound, and together they carry every transaction.
BOOST_AUTO_TEST_CASE(shorttx_replies_fit_the_unsolicited_bound) {
    lotus::v2::net::ShortTxResponse resp;
    for (size_t i = 0; i < 3; ++i) {
        CMutableTransaction tx;
        tx.vin.emplace_back(TxId{ArithToUint256(arith_uint256{i + 1})}, 0);
        tx.vout.emplace_back(
            Amount::zero(),
            CScript() << OP_RETURN
                      << std::vector<uint8_t>(MAX_PROTOCOL_MESSAGE_LENGTH / 2,
                                              uint8_t(i)));
        resp.txs.push_back(MakeTransactionRef(std::move(tx)));
    }
    CMutableTransaction small;
    small.vin.emplace_back(TxId{uint256::ONE}, 1);
    small.vout.emplace_back(Amount::zero(), CScript() << OP_RETURN);
    resp.txs.push_back(MakeTransactionRef(std::move(small)));
    BOOST_REQUIRE_GT(::GetSerializeSize(resp), MAX_PROTOCOL_MESSAGE_LENGTH);
    const std::vector<lotus::v2::net::ShortTxResponse> replies{
        lotus::v2::net::SplitShortTxReply(0, uint256::ONE, resp.txs)};
    BOOST_CHECK_GT(replies.size(), 1U);
    size_t sent{0};
    for (const lotus::v2::net::ShortTxResponse &reply : replies) {
        BOOST_CHECK_LE(::GetSerializeSize(reply), MAX_PROTOCOL_MESSAGE_LENGTH);
        sent += reply.txs.size();
    }
    BOOST_CHECK_EQUAL(sent, resp.txs.size());
}

// Final pass F4: a blockundo reply spends a coin per input, and no input is
// smaller than the smallest input a V2 block can hold: a legacy input with
// an empty scriptSig (an outpoint, a one-byte length and the sequence; a V2
// spend is larger).
BOOST_AUTO_TEST_CASE(undo_bound_counts_inputs) {
    const uint64_t min_input{::GetSerializeSize(CTxIn{})};
    BOOST_CHECK_EQUAL(min_input, 41U);
    const uint64_t coin{9 + lotus::v2::MAX_COIN_BYTES};
    // The bound allows the larger of the two monetary records.
    const uint64_t fixed{32 + lotus::v2::MONETARY_RECORD_BYTES + 9};
    BOOST_CHECK_EQUAL(MaxBlockUndoReplyBytes(min_input * 1000),
                      fixed + 1000 * coin);
}

// Final pass F5: a grant a message holds outlives its deadline by at most
// the download timeout, so a peer that trickles a large message cannot keep
// its grants (and its budget) forever.
BOOST_AUTO_TEST_CASE(held_grant_is_bounded_by_the_download_timeout) {
    const Config &config{GetConfig()};
    SetMockTime(1'000'000);
    SolicitedReplies replies;
    replies.SetDownloadTimeout(10s);
    const CBlockHeader header{SizedHeader(3 * MAX_PROTOCOL_MESSAGE_LENGTH, 11)};
    const BlockHash hash{header.GetHash()};
    const uint64_t bound{MaxBlockReplyBytes(header.GetSize())};
    replies.SetBlockSize(uint256{hash}, header.GetSize());
    replies.OnSend(NetMsgType::GETDATA, GetDataPayload({CInv{MSG_BLOCK, hash}}));
    V1TransportDeserializer des{config, 0, &replies};
    CMessageHeader hdr{config.GetChainParams().NetMagic(), NetMsgType::BLOCK,
                       uint32_t(bound)};
    DataStream ss{};
    ss << hdr;
    Span<const uint8_t> span{UCharCast(ss.data()), ss.size()};
    BOOST_CHECK_GT(des.Read(config, span), 0);

    SetMockTime(1'000'000 + 3600);
    replies.Expire(GetTime<std::chrono::microseconds>());
    BOOST_CHECK_EQUAL(replies.Outstanding(), 0U);
    BOOST_CHECK_EQUAL(replies.Budget()->PayloadLimit(),
                      MAX_PROTOCOL_MESSAGE_LENGTH);
    BOOST_CHECK(!replies.OnReceived(NetMsgType::BLOCK,
                                    BlockReplyPayload(header, bound)));
    SetMockTime(0);
}

// Final pass F5: a large frame in transit (QUIC) defers expiry for at most
// the download timeout from its start.
BOOST_AUTO_TEST_CASE(in_transit_frame_defers_expiry_for_a_bounded_time) {
    SetMockTime(1'000'000);
    SolicitedReplies replies;
    replies.SetDownloadTimeout(10s);
    replies.OnSend(NetMsgType::GETUTXOSHARD, BlockIdPayload(uint256::ONE, 35));
    replies.Budget()->LargeMessageStarted();
    SetMockTime(1'000'000 + 3600);
    replies.Expire(GetTime<std::chrono::microseconds>());
    BOOST_CHECK_EQUAL(replies.Outstanding(), 0U);
    SetMockTime(0);
}

// Review R1: a utxoshard reply is bounded by the shard's structure, a
// blockundo reply by the undo the requested block can have, from the size its
// header commits to; neither by the frame, and neither admits the other.
BOOST_AUTO_TEST_CASE(fast_sync_grants_follow_the_commitment) {
    const uint64_t big{MAX_PROTOCOL_MESSAGE_LENGTH + uint64_t{1}};
    const uint64_t coin{9 + lotus::v2::MAX_COIN_BYTES};
    SolicitedReplies replies;

    const uint64_t shard{32 + 1 + 2 + 8 * 32 + 9 +
                         lotus::v2::kMaxUtxoShardLeaves * coin};
    replies.OnSend(NetMsgType::GETUTXOSHARD, BlockIdPayload(uint256::ONE, 35));
    BOOST_CHECK(replies.Admits(NetMsgType::UTXOSHARD, shard));
    BOOST_CHECK(!replies.Admits(NetMsgType::UTXOSHARD, shard + 1));
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCKUNDO, big));
    BOOST_CHECK(replies.OnReceived(NetMsgType::UTXOSHARD,
                                   std::vector<uint8_t>(big, 0)));
    BOOST_CHECK_EQUAL(replies.Outstanding(), 0U);

    // Undo for a block whose size this node has not noted: nothing large.
    const uint256 unknown{uint256S("0x0f")};
    replies.OnSend(NetMsgType::GETBLOCKUNDO, BlockIdPayload(unknown, 32));
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCKUNDO, big));

    // A 1 MB block spends at most 1e6 / 41 coins (the smallest input).
    const uint256 id{uint256S("0x0e")};
    const uint64_t size{1'000'000};
    const uint64_t undo{32 + lotus::v2::MONETARY_RECORD_BYTES + 9 +
                        (size / 41) * coin};
    replies.SetBlockSize(id, size);
    replies.OnSend(NetMsgType::GETBLOCKUNDO, BlockIdPayload(id, 32));
    BOOST_CHECK(replies.Admits(NetMsgType::BLOCKUNDO, undo));
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCKUNDO, undo + 1));
    // It answers its own block only.
    BOOST_CHECK(!replies.OnReceived(NetMsgType::BLOCKUNDO,
                                    BlockIdPayload(unknown, big)));
    BOOST_CHECK(
        replies.OnReceived(NetMsgType::BLOCKUNDO, BlockIdPayload(id, big)));
}

// Review R2: a block request whose header size this node has not noted grants
// nothing above the unsolicited bound. A block or compact block reply notes
// its header's size for the requests that follow (getblocktxn).
BOOST_AUTO_TEST_CASE(unknown_block_size_grants_nothing_large) {
    const uint64_t big{MAX_PROTOCOL_MESSAGE_LENGTH + uint64_t{1}};
    SolicitedReplies replies;
    const CBlockHeader header{SizedHeader(3 * MAX_PROTOCOL_MESSAGE_LENGTH, 7)};
    const BlockHash hash{header.GetHash()};
    replies.OnSend(NetMsgType::GETDATA,
                   GetDataPayload({CInv{MSG_CMPCT_BLOCK, hash}}));
    BOOST_CHECK(!replies.Admits(NetMsgType::CMPCTBLOCK, big));
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCK, big));
    BOOST_CHECK_EQUAL(replies.Budget()->PayloadLimit(),
                      MAX_PROTOCOL_MESSAGE_LENGTH);

    BOOST_CHECK(replies.OnReceived(NetMsgType::CMPCTBLOCK,
                                   BlockReplyPayload(header, 1000)));
    DataStream ss{};
    ss << hash << std::vector<uint8_t>(3, 0);
    replies.OnSend(NetMsgType::GETBLOCKTXN, MakeUCharSpan(ss));
    const uint64_t bound{MaxBlockReplyBytes(header.GetSize())};
    BOOST_CHECK(replies.Admits(NetMsgType::BLOCKTXN, bound));
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCKTXN, bound + 1));
}

// Review R3: a reply consumes the grant it answers whatever its size, and the
// grants of one kind cannot push out another's.
BOOST_AUTO_TEST_CASE(small_replies_consume_their_grant) {
    SolicitedReplies replies;
    const CBlockHeader header{SizedHeader(3 * MAX_PROTOCOL_MESSAGE_LENGTH, 8)};
    const BlockHash hash{header.GetHash()};
    const uint64_t bound{MaxBlockReplyBytes(header.GetSize())};
    replies.SetBlockSize(uint256{hash}, header.GetSize());
    replies.OnSend(NetMsgType::GETDATA, GetDataPayload({CInv{MSG_BLOCK, hash}}));
    BOOST_CHECK_EQUAL(replies.Outstanding(), 1U);
    // (A real block of that size is large; any reply naming it counts.)
    BOOST_CHECK(
        replies.OnReceived(NetMsgType::BLOCK, BlockReplyPayload(header, 1000)));
    BOOST_CHECK_EQUAL(replies.Outstanding(), 0U);
    BOOST_CHECK_EQUAL(replies.Budget()->PayloadLimit(),
                      MAX_PROTOCOL_MESSAGE_LENGTH);
    // So a second, large copy is not admitted.
    BOOST_CHECK(!replies.OnReceived(NetMsgType::BLOCK,
                                    BlockReplyPayload(header, bound)));

    // A block grant outlives any number of shard grants.
    replies.OnSend(NetMsgType::GETDATA, GetDataPayload({CInv{MSG_BLOCK, hash}}));
    for (size_t i = 0;
         i < 2 * SolicitedReplies::MaxGrants(SolicitedReplyKind::UTXO_SHARD);
         ++i) {
        replies.OnSend(NetMsgType::GETUTXOSHARD,
                       BlockIdPayload(uint256::ONE, 35));
    }
    BOOST_CHECK(
        replies.OnReceived(NetMsgType::BLOCK, BlockReplyPayload(header, bound)));
}

// Review R7: a reply admitted when its header arrived is not refused because
// its grant's deadline passes while its body is still arriving.
BOOST_AUTO_TEST_CASE(admitted_reply_survives_its_deadline) {
    const Config &config{GetConfig()};
    SetMockTime(1'000'000);
    SolicitedReplies replies;
    // Grants last 16 * 5 s; a message holds one 5 s more from its header.
    replies.SetDownloadTimeout(5s);
    const CBlockHeader header{SizedHeader(3 * MAX_PROTOCOL_MESSAGE_LENGTH, 9)};
    const BlockHash hash{header.GetHash()};
    const uint64_t bound{MaxBlockReplyBytes(header.GetSize())};
    replies.SetBlockSize(uint256{hash}, header.GetSize());
    replies.OnSend(NetMsgType::GETDATA, GetDataPayload({CInv{MSG_BLOCK, hash}}));

    SetMockTime(1'000'000 + 79);
    V1TransportDeserializer des{config, 0, &replies};
    CMessageHeader hdr{config.GetChainParams().NetMagic(), NetMsgType::BLOCK,
                       uint32_t(bound)};
    DataStream ss{};
    ss << hdr;
    Span<const uint8_t> span{UCharCast(ss.data()), ss.size()};
    BOOST_CHECK_GT(des.Read(config, span), 0);

    SetMockTime(1'000'000 + 82);
    replies.Expire(GetTime<std::chrono::microseconds>());
    BOOST_CHECK_EQUAL(replies.Budget()->PayloadLimit(), bound);
    BOOST_CHECK(
        replies.OnReceived(NetMsgType::BLOCK, BlockReplyPayload(header, bound)));
    SetMockTime(0);
}

// Review R6: notfound releases grants by lookup; a notfound full of other
// invs still releases the one it names.
BOOST_AUTO_TEST_CASE(notfound_releases_by_hash) {
    SolicitedReplies replies;
    const CBlockHeader header{SizedHeader(3 * MAX_PROTOCOL_MESSAGE_LENGTH, 10)};
    const BlockHash hash{header.GetHash()};
    replies.SetBlockSize(uint256{hash}, header.GetSize());
    std::vector<CInv> many;
    for (size_t i = 0;
         i < SolicitedReplies::MaxGrants(SolicitedReplyKind::BLOCK) - 2; ++i) {
        many.emplace_back(MSG_BLOCK, ArithToUint256(arith_uint256{i + 1}));
    }
    replies.OnSend(NetMsgType::GETDATA, GetDataPayload(many));
    replies.OnSend(NetMsgType::GETDATA, GetDataPayload({CInv{MSG_BLOCK, hash}}));
    std::vector<CInv> notfound;
    for (size_t i = 0; i < 50'000; ++i) {
        notfound.emplace_back(MSG_TX, ArithToUint256(arith_uint256{i + 7}));
    }
    notfound.emplace_back(MSG_BLOCK, hash);
    const size_t before{replies.Outstanding()};
    BOOST_CHECK(replies.OnReceived(NetMsgType::NOTFOUND, GetDataPayload(notfound)));
    BOOST_CHECK_EQUAL(replies.Outstanding(), before - 1);
    BOOST_CHECK_EQUAL(replies.Budget()->PayloadLimit(),
                      MAX_PROTOCOL_MESSAGE_LENGTH);
}

// A grant raises only its own peer's bound, in the deserializer and in the
// transport: an unsolicited peer cannot send a large message, or make its
// transport keep large buffers, while another peer has a block in flight.
BOOST_AUTO_TEST_CASE(solicited_grants_are_per_peer) {
    const uint64_t big{MAX_PROTOCOL_MESSAGE_LENGTH + uint64_t{1}};
    SolicitedReplies granted;
    SolicitedReplies unsolicited;
    auto info{std::make_shared<WebSocketTransportInfo>()};
    unsolicited.UseBudget(info->receive_budget);
    WebSocketCodec codec{WebSocketCodec::Role::SERVER,
                         P2PWebSocketCompression::NONE, info->receive_budget};
    const uint64_t wire_before{codec.MaxWireMessageSize()};

    CBlockHeader header;
    header.nHeaderVersion = lotus::v2::kHeaderVersion;
    granted.Grant(SolicitedReplyKind::BLOCK, uint256{header.GetHash()},
                  MAX_SOLICITED_PAYLOAD_LENGTH,
                  std::chrono::microseconds::max());
    granted.OnSend(NetMsgType::GETUTXOSHARD, std::vector<uint8_t>(40, 0));
    BOOST_CHECK(granted.Admits(NetMsgType::BLOCK, big));

    BOOST_CHECK(!unsolicited.Admits(NetMsgType::BLOCK, big));
    BOOST_CHECK(!unsolicited.Admits(NetMsgType::UTXOSHARD, big));
    BOOST_CHECK_EQUAL(info->receive_budget->PayloadLimit(),
                      MAX_PROTOCOL_MESSAGE_LENGTH);
    BOOST_CHECK_EQUAL(codec.PlainMessageLimit(),
                      MAX_PROTOCOL_MESSAGE_LENGTH +
                          CMessageHeader::HEADER_SIZE);
    BOOST_CHECK_EQUAL(codec.MaxWireMessageSize(), wire_before);

    // Its own grant raises it.
    unsolicited.Grant(SolicitedReplyKind::BLOCK, uint256{header.GetHash()},
                      2 * MAX_PROTOCOL_MESSAGE_LENGTH,
                      std::chrono::microseconds::max());
    BOOST_CHECK_EQUAL(codec.PlainMessageLimit(),
                      2 * MAX_PROTOCOL_MESSAGE_LENGTH +
                          CMessageHeader::HEADER_SIZE);
    BOOST_CHECK_GT(codec.MaxWireMessageSize(), wire_before);
}

// The deserializers bound each message by the peer's outstanding requests,
// before reading its body.
BOOST_AUTO_TEST_CASE(deserializer_admits_large_messages_only_when_solicited) {
    const Config &config{GetConfig()};
    const uint64_t big{MAX_PROTOCOL_MESSAGE_LENGTH + 1};
    const auto header_bytes = [&](const char *type, uint64_t size) {
        CMessageHeader hdr{config.GetChainParams().NetMagic(), type, size};
        DataStream ss{};
        ss << hdr;
        return std::vector<uint8_t>(UCharCast(ss.data()),
                                    UCharCast(ss.data()) + ss.size());
    };
    SolicitedReplies replies;
    {
        V1TransportDeserializer des{config, 0, &replies};
        const auto bytes{header_bytes(NetMsgType::BLOCK, big)};
        Span<const uint8_t> span{bytes};
        BOOST_CHECK_LT(des.Read(config, span), 0);
    }
    {
        V1TransportDeserializer des{config, 0, &replies};
        const auto bytes{header_bytes(NetMsgType::BLOCK,
                                      MAX_PROTOCOL_MESSAGE_LENGTH)};
        Span<const uint8_t> span{bytes};
        BOOST_CHECK_GT(des.Read(config, span), 0);
    }
    CBlockHeader header;
    header.nHeaderVersion = lotus::v2::kHeaderVersion;
    replies.SetBlockSize(uint256{header.GetHash()},
                         MAX_SOLICITED_PAYLOAD_LENGTH);
    replies.OnSend(NetMsgType::GETDATA,
                   GetDataPayload({CInv{MSG_BLOCK, header.GetHash()}}));
    {
        V1TransportDeserializer des{config, 0, &replies};
        const auto bytes{header_bytes(NetMsgType::BLOCK, big)};
        Span<const uint8_t> span{bytes};
        BOOST_CHECK_GT(des.Read(config, span), 0);
    }
    {
        V1TransportDeserializer des{config, 0, &replies};
        const auto bytes{header_bytes(NetMsgType::TX, big)};
        Span<const uint8_t> span{bytes};
        BOOST_CHECK_LT(des.Read(config, span), 0);
    }

    // A grant's bound is checked as soon as the header arrives.
    SolicitedReplies bounded;
    CBlockHeader sized;
    sized.nHeaderVersion = lotus::v2::kHeaderVersion;
    sized.SetSize(2 * MAX_PROTOCOL_MESSAGE_LENGTH);
    const uint64_t bound{MaxBlockReplyBytes(sized.GetSize())};
    bounded.Grant(SolicitedReplyKind::BLOCK, uint256{sized.GetHash()}, bound,
                  std::chrono::microseconds::max());
    {
        V1TransportDeserializer des{config, 0, &bounded};
        const auto bytes{header_bytes(NetMsgType::BLOCK, bound)};
        Span<const uint8_t> span{bytes};
        BOOST_CHECK_GT(des.Read(config, span), 0);
    }
    {
        V1TransportDeserializer des{config, 0, &bounded};
        const auto bytes{header_bytes(NetMsgType::BLOCK, bound + 1)};
        Span<const uint8_t> span{bytes};
        BOOST_CHECK_LT(des.Read(config, span), 0);
    }
}

// A message's length is 64-bit: a block of 4 GiB or more is framed like any
// other. Only headers are read here, and a header reserves nothing.
BOOST_AUTO_TEST_CASE(message_length_is_64_bit) {
    const Config &config{GetConfig()};
    BOOST_CHECK_EQUAL(CMessageHeader::MESSAGE_SIZE_SIZE, 8U);
    BOOST_CHECK_EQUAL(CMessageHeader::HEADER_SIZE, 28U);
    constexpr uint64_t FOUR_GIB{uint64_t{1} << 32};
    // The eight bytes are the length, little-endian, after magic and type.
    {
        CMessageHeader hdr{config.GetChainParams().NetMagic(),
                           NetMsgType::BLOCK, 5 * FOUR_GIB + 7};
        DataStream ss{};
        ss << hdr;
        BOOST_REQUIRE_EQUAL(ss.size(), CMessageHeader::HEADER_SIZE);
        BOOST_CHECK_EQUAL(
            ReadLE64(UCharCast(ss.data()) + CMessageHeader::MESSAGE_SIZE_OFFSET),
            5 * FOUR_GIB + 7);
        CMessageHeader back;
        ss >> back;
        BOOST_CHECK_EQUAL(back.nMessageSize, 5 * FOUR_GIB + 7);
    }

    CBlockHeader sized;
    sized.nHeaderVersion = lotus::v2::kHeaderVersion;
    sized.SetSize(5 * FOUR_GIB);
    const uint64_t bound{MaxBlockReplyBytes(sized.GetSize())};
    BOOST_CHECK_GT(bound, 5 * FOUR_GIB);
    const auto grant = [&](SolicitedReplies &replies, bool granted) {
        if (granted) {
            replies.Grant(SolicitedReplyKind::BLOCK, uint256{sized.GetHash()},
                          bound, std::chrono::microseconds::max());
        }
    };

    // The plain header: admitted up to the grant, refused one byte above it,
    // and refused without a grant. A length that is small modulo 2^32 is
    // still the large length it says.
    const auto v1_accepts = [&](bool granted, uint64_t size) {
        SolicitedReplies replies;
        grant(replies, granted);
        CMessageHeader hdr{config.GetChainParams().NetMagic(),
                           NetMsgType::BLOCK, size};
        DataStream ss{};
        ss << hdr;
        V1TransportDeserializer des{config, 0, &replies};
        Span<const uint8_t> span{UCharCast(ss.data()), ss.size()};
        return des.Read(config, span) > 0;
    };
    BOOST_CHECK(v1_accepts(true, bound));
    BOOST_CHECK(!v1_accepts(true, bound + 1));
    BOOST_CHECK(!v1_accepts(false, FOUR_GIB + 1));
    BOOST_CHECK(v1_accepts(false, 1));

    // The p2p-lotus prefix between the connection manager and the WebSocket
    // socket: the same, with the message id counted in the length.
    const auto v2_accepts = [&](bool granted, uint64_t size) {
        SolicitedReplies replies;
        grant(replies, granted);
        std::vector<uint8_t> bytes(8);
        WriteLE64(bytes.data(), size + 1);
        bytes.push_back(*GetP2PV2MessageId(NetMsgType::BLOCK));
        // The size is checked when the first byte of the payload arrives.
        bytes.push_back(0);
        P2PV2TransportDeserializer des{config, 0, &replies};
        Span<const uint8_t> span{bytes};
        return des.Read(config, span) > 0;
    };
    BOOST_CHECK(v2_accepts(true, bound));
    BOOST_CHECK(!v2_accepts(true, bound + 1));
    BOOST_CHECK(!v2_accepts(false, FOUR_GIB + 1));
    BOOST_CHECK(v2_accepts(false, 1));

    // Bounds saturate; they never wrap to a small number.
    constexpr uint64_t MAX{std::numeric_limits<uint64_t>::max()};
    BOOST_CHECK_EQUAL(MaxBlockReplyBytes(MAX), MAX_SOLICITED_PAYLOAD_LENGTH);
    BOOST_CHECK_EQUAL(MaxBlockReplyBytes(MAX - 1),
                      MAX_SOLICITED_PAYLOAD_LENGTH);
    // The receive buffer follows the bytes that arrive, whatever the header
    // declares.
    BOOST_CHECK_EQUAL(NextReceiveBufferSize(5 * FOUR_GIB, 0, 10),
                      10U + SOCKET_RECEIVE_CHUNK);
    BOOST_CHECK_EQUAL(NextReceiveBufferSize(MAX, MAX - 5, 5), MAX);
}

// The V1 receive buffer grows a socket read ahead of the copy, never past the
// message. Near 2^32 and near 2^64 the sum must not wrap: a wrapped size
// would shrink the buffer below the bytes about to be copied.
BOOST_AUTO_TEST_CASE(receive_buffer_growth_does_not_wrap) {
    const uint64_t size{MAX_SOLICITED_PAYLOAD_LENGTH};
    BOOST_CHECK_EQUAL(NextReceiveBufferSize(1000, 0, 10), 1000U);
    constexpr uint64_t ahead{SOCKET_RECEIVE_CHUNK};
    BOOST_CHECK_EQUAL(NextReceiveBufferSize(size, 0, 10), 10U + ahead);
    for (const uint64_t received :
         {size - ahead - 100, size - ahead, size - ahead + 1,
          uint64_t{0xFFFFFFFF} - ahead, size - 4096, size - 1}) {
        const uint64_t incoming{std::min<uint64_t>(4096, size - received)};
        const uint64_t grown{NextReceiveBufferSize(size, received, incoming)};
        BOOST_CHECK_GE(grown, received + incoming);
        BOOST_CHECK_LE(grown, size);
    }
}

// Final pass: grants per kind are the requests of that kind this node keeps
// in flight to one peer.
BOOST_AUTO_TEST_CASE(grant_caps_follow_the_in_flight_caps) {
    using K = SolicitedReplyKind;
    BOOST_CHECK_EQUAL(SolicitedReplies::MaxGrants(K::BLOCK),
                      size_t(MAX_BLOCKS_IN_TRANSIT_PER_PEER) + 1);
    BOOST_CHECK_EQUAL(SolicitedReplies::MaxGrants(K::CMPCT_BLOCK),
                      size_t(MAX_BLOCKS_IN_TRANSIT_PER_PEER) + 1);
    BOOST_CHECK_EQUAL(SolicitedReplies::MaxGrants(K::BLOCK_TXN),
                      SolicitedReplies::MaxGrants(K::CMPCT_BLOCK));
    BOOST_CHECK_EQUAL(SolicitedReplies::MaxGrants(K::UTXO_SHARD),
                      lotus::v2::kFastSyncShardCount);
    BOOST_CHECK_EQUAL(SolicitedReplies::MaxGrants(K::BLOCK_UNDO), 1U);
    BOOST_CHECK_EQUAL(SolicitedReplies::MAX_BLOCK_SIZES,
                      SolicitedReplies::MaxGrants(K::BLOCK) +
                          SolicitedReplies::MaxGrants(K::CMPCT_BLOCK));

    SolicitedReplies replies;
    for (size_t i = 0; i < 2 * lotus::v2::kFastSyncShardCount; ++i) {
        replies.OnSend(NetMsgType::GETUTXOSHARD,
                       BlockIdPayload(uint256::ONE, 35));
    }
    BOOST_CHECK_EQUAL(replies.Outstanding(), lotus::v2::kFastSyncShardCount);
    replies.OnSend(NetMsgType::GETBLOCKUNDO, BlockIdPayload(uint256::ONE, 32));
    replies.OnSend(NetMsgType::GETBLOCKUNDO, BlockIdPayload(uint256S("0x02"), 32));
    BOOST_CHECK_EQUAL(replies.Outstanding(),
                      lotus::v2::kFastSyncShardCount + 1);

    // Committed sizes are kept for as many blocks as grants can name.
    for (size_t i = 0; i <= SolicitedReplies::MAX_BLOCK_SIZES; ++i) {
        replies.SetBlockSize(ArithToUint256(arith_uint256{i + 1}), 1000 + i);
    }
    BOOST_CHECK(!replies.KnownBlockSize(ArithToUint256(arith_uint256{1})));
    BOOST_CHECK_EQUAL(*replies.KnownBlockSize(ArithToUint256(arith_uint256{2})),
                      1001U);
}

// Final pass F4: with the block's body at hand, its undo is bounded by the
// coins its inputs spend rather than by its size.
BOOST_AUTO_TEST_CASE(undo_bound_uses_known_spent_coins) {
    const uint64_t big{MAX_PROTOCOL_MESSAGE_LENGTH + uint64_t{1}};
    SolicitedReplies replies;
    const uint256 id{uint256S("0x0d")};
    const uint64_t size{100'000'000};
    replies.SetBlockSize(id, size, /*spent_coins=*/10);
    BOOST_CHECK_EQUAL(*replies.KnownSpentCoins(id), 10U);
    const uint64_t undo{MaxBlockUndoReplyBytesForCoins(10)};
    BOOST_CHECK_LT(undo, MaxBlockUndoReplyBytes(size));
    replies.OnSend(NetMsgType::GETBLOCKUNDO, BlockIdPayload(id, 32));
    BOOST_CHECK(replies.Admits(NetMsgType::BLOCKUNDO, undo));
    BOOST_CHECK(!replies.Admits(NetMsgType::BLOCKUNDO, std::max(undo + 1, big)));
    // Noting the size alone keeps the count; a different size drops it.
    replies.SetBlockSize(id, size);
    BOOST_CHECK_EQUAL(*replies.KnownSpentCoins(id), 10U);
    replies.SetBlockSize(id, size + 1);
    BOOST_CHECK(!replies.KnownSpentCoins(id));
    // Only the frame caps the bound, which saturates without overflow.
    BOOST_CHECK_LT(MaxBlockUndoReplyBytesForCoins(1000),
                   MaxBlockUndoReplyBytesForCoins(1001));
    BOOST_CHECK_EQUAL(
        MaxBlockUndoReplyBytesForCoins(std::numeric_limits<uint64_t>::max()),
        MAX_SOLICITED_PAYLOAD_LENGTH);
}

// Final pass constants: the bounds' fixed parts are what the encoders write
// (a count's CompactSize taken at its widest), and the smallest input is
// what a default input serializes to.
BOOST_AUTO_TEST_CASE(reply_bounds_match_the_encoders) {
    BOOST_CHECK_EQUAL(MIN_SPENDING_INPUT_BYTES, ::GetSerializeSize(CTxIn{}));

    lotus::v2::UtxoShardMessage shard;
    shard.prefix_depth = lotus::v2::kMaxUtxoShardPrefixDepth;
    shard.boundary_siblings.resize(lotus::v2::kMaxUtxoShardPrefixDepth -
                                   lotus::v2::kMinUtxoShardPrefixDepth);
    std::vector<uint8_t> out;
    std::string error;
    BOOST_REQUIRE_MESSAGE(lotus::v2::EncodeUtxoShardMessage(shard, out, error),
                          error);
    const uint64_t coin{9 + lotus::v2::MAX_COIN_BYTES};
    // One-byte coin count as encoded; nine at most.
    BOOST_CHECK_EQUAL(MaxUtxoShardReplyBytes(),
                      out.size() - 1 + 9 +
                          lotus::v2::kMaxUtxoShardLeaves * coin);

    lotus::v2::BlockUndoMessage undo;
    out.clear();
    BOOST_REQUIRE_MESSAGE(lotus::v2::EncodeBlockUndoMessage(undo, undo.prior_spent_coins.size(), out, error),
                          error);
    // One-byte spent count as encoded; nine at most.
    BOOST_CHECK_EQUAL(out.size(), 32U + undo.parent_monetary_state.size() + 1);
    // The bound allows the larger of the two monetary records.
    BOOST_CHECK_EQUAL(MaxBlockUndoReplyBytesForCoins(0),
                      32 + lotus::v2::MONETARY_RECORD_BYTES + 9);
}

// Final pass F5: a transport's in-transit count follows the messages the
// deserializer will hold a grant for, whatever the frames looked like.
BOOST_AUTO_TEST_CASE(frame_decoding_keeps_in_transit_balanced) {
    const uint64_t big{MAX_PROTOCOL_MESSAGE_LENGTH + uint64_t{1}};
    P2PReceiveBudget budget;
    // Counted and large: stays counted until its header is read.
    budget.LargeMessageStarted();
    budget.FrameDecoded(/*counted=*/true, big);
    BOOST_CHECK_EQUAL(budget.LargeMessagesInTransit(), 1U);
    budget.LargeMessageHeaderRead();
    BOOST_CHECK_EQUAL(budget.LargeMessagesInTransit(), 0U);
    // Counted, decoded small: no header read will come.
    budget.LargeMessageStarted();
    budget.FrameDecoded(/*counted=*/true, 1000);
    BOOST_CHECK_EQUAL(budget.LargeMessagesInTransit(), 0U);
    // Not counted (compressed), decoded large: counted now, so its header
    // read does not take another message's count.
    budget.FrameDecoded(/*counted=*/false, big);
    BOOST_CHECK_EQUAL(budget.LargeMessagesInTransit(), 1U);
    budget.LargeMessageHeaderRead();
    BOOST_CHECK_EQUAL(budget.LargeMessagesInTransit(), 0U);
    // Not counted, small: nothing.
    budget.FrameDecoded(/*counted=*/false, 1000);
    BOOST_CHECK_EQUAL(budget.LargeMessagesInTransit(), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
