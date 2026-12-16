// Copyright (c) 2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <config.h>
#include <net.h>
#include <net_processing.h>
#include <node/protocol_version.h>
#include <primitives/block.h>
#include <seeder/bitcoin.h>
#include <serialize.h>
#include <streams.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

namespace {

class CSeederNodeTest : public CSeederNode {
public:
    using CSeederNode::CSeederNode;
    using CSeederNode::ProcessMessage;

    std::vector<CNetMessage> GetMessages() const {
        P2PV2TransportDeserializer decoder(GetConfig(), 0);
        const auto &stream = GetSendBuffer();
        auto bytes = Span<const uint8_t>{MakeUCharSpan(stream)};
        std::vector<CNetMessage> messages;
        while (!bytes.empty()) {
            BOOST_REQUIRE_GT(decoder.Read(GetConfig(), bytes), 0);
            BOOST_REQUIRE(decoder.Complete());
            bool rejected{false};
            messages.push_back(decoder.GetMessage(NodeClock::epoch, rejected));
            BOOST_CHECK(!rejected);
        }
        return messages;
    }
};

struct SeederTestingSetup {
    SeederTestingSetup() {
        SelectParams(ChainType::REGTEST);
        const in_addr loopback{htonl(0x7f000001)};
        service = CService{loopback, Params().GetDefaultPort()};
        addresses.emplace_back(service, NODE_NETWORK);
        test_node = std::make_unique<CSeederNodeTest>(service, &addresses);
    }

    CService service;
    std::vector<CAddress> addresses;
    std::unique_ptr<CSeederNodeTest> test_node;
};

DataStream VersionMessage(const CService &service, std::string subver,
                          int protocol = PROTOCOL_VERSION) {
    DataStream message;
    message << protocol << uint64_t{NODE_NETWORK} << GetTime()
            << uint64_t{0} << WithParams(CNetAddr::V1, service)
            << uint64_t{0} << WithParams(CNetAddr::V1, CService{})
            << uint64_t{1} << subver << int32_t{0} << false << uint64_t{0}
            << Params().GenesisBlock().GetHash();
    return message;
}

void BeginGenesisProbe(CSeederNodeTest &node, const CService &service) {
    auto version = VersionMessage(service, "/Lotus:2.0.0/");
    BOOST_REQUIRE(node.ProcessMessage(NetMsgType::VERSION, version) ==
                  PeerMessagingState::AwaitingMessages);
    DataStream verack;
    BOOST_REQUIRE(node.ProcessMessage(NetMsgType::VERACK, verack) ==
                  PeerMessagingState::AwaitingMessages);
    BOOST_CHECK(!node.IsCheckpointVerified());
}

DataStream HeadersMessage(const CBlockHeader &header) {
    DataStream message;
    message << std::vector<CBlockHeader>{header};
    return message;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(p2p_messaging_tests, SeederTestingSetup)

BOOST_AUTO_TEST_CASE(probe_requests_pinned_genesis_before_addresses) {
    auto &node = *test_node;
    BOOST_CHECK_EQUAL(node.GetClientVersion(), 0);
    BeginGenesisProbe(node, service);
    BOOST_CHECK_EQUAL(node.GetClientSubVersion(), "/Lotus:2.0.0/");
    auto messages = node.GetMessages();
    BOOST_REQUIRE_EQUAL(messages.size(), 3U);
    BOOST_CHECK_EQUAL(messages[0].m_type, NetMsgType::VERACK);
    BOOST_CHECK_EQUAL(messages[1].m_type, NetMsgType::SENDADDRV2);
    BOOST_CHECK_EQUAL(messages[2].m_type, NetMsgType::GETHEADERS);
    CBlockLocator locator;
    BlockHash stop;
    messages[2].m_recv >> locator >> stop;
    BOOST_CHECK(locator.IsNull());
    BOOST_CHECK(stop == Params().GetConsensus().hashGenesisBlock);
    BOOST_CHECK(messages[2].m_recv.empty());

    DataStream unsolicited;
    unsolicited << WithParams(CAddress::V2_NETWORK, addresses);
    BOOST_CHECK(node.ProcessMessage(NetMsgType::ADDRV2, unsolicited) ==
                PeerMessagingState::AwaitingMessages);
    BOOST_CHECK_EQUAL(addresses.size(), 1U);

    auto headers = HeadersMessage(Params().GenesisBlock().GetBlockHeader());
    BOOST_CHECK(node.ProcessMessage(NetMsgType::HEADERS, headers) ==
                PeerMessagingState::AwaitingMessages);
    BOOST_CHECK(node.IsCheckpointVerified());
    BOOST_CHECK_EQUAL(node.GetBan(), 0);
    messages = node.GetMessages();
    BOOST_REQUIRE_EQUAL(messages.size(), 4U);
    BOOST_CHECK_EQUAL(messages[3].m_type, NetMsgType::GETADDR);
}

BOOST_AUTO_TEST_CASE(identity_uses_height_parent_header_version_and_signing_chain) {
    const auto header = Params().GenesisBlock().GetBlockHeader();
    const auto expected = Params().GetConsensus().hashGenesisBlock;
    const auto chain_id = Params().V2ChainId();
    BOOST_CHECK(SeederGenesisMatches(header, expected, chain_id));
    auto other_chain_id = chain_id;
    other_chain_id[0] ^= 1;
    BOOST_CHECK(!SeederGenesisMatches(header, expected, other_chain_id));
    auto other_header = header;
    other_header.nHeight = 1;
    BOOST_CHECK(!SeederGenesisMatches(other_header, expected, chain_id));
    other_header = header;
    other_header.hashPrevBlock = BlockHash{uint256::ONE};
    BOOST_CHECK(!SeederGenesisMatches(other_header, expected, chain_id));
    other_header = header;
    other_header.nHeaderVersion ^= 1;
    BOOST_CHECK(!SeederGenesisMatches(other_header, expected, chain_id));
}

BOOST_AUTO_TEST_CASE(wrong_genesis_fails_probe) {
    auto &node = *test_node;
    BeginGenesisProbe(node, service);
    auto wrong_genesis = Params().GenesisBlock().GetBlockHeader();
    ++wrong_genesis.nNonce;
    auto reply = HeadersMessage(wrong_genesis);
    BOOST_CHECK(node.ProcessMessage(NetMsgType::HEADERS, reply) ==
                PeerMessagingState::Finished);
    BOOST_CHECK_GT(node.GetBan(), 0);
    BOOST_CHECK(!node.IsCheckpointVerified());
}

BOOST_AUTO_TEST_CASE(empty_or_tip_headers_do_not_verify_genesis) {
    auto &node = *test_node;
    BeginGenesisProbe(node, service);
    DataStream empty;
    WriteCompactSize(empty, 0);
    BOOST_CHECK(node.ProcessMessage(NetMsgType::HEADERS, empty) ==
                PeerMessagingState::AwaitingMessages);
    auto tip = Params().GenesisBlock().GetBlockHeader();
    tip.nHeight = 1;
    auto unsolicited = HeadersMessage(tip);
    BOOST_CHECK(node.ProcessMessage(NetMsgType::HEADERS, unsolicited) ==
                PeerMessagingState::AwaitingMessages);
    BOOST_CHECK(!node.IsCheckpointVerified());

    DataStream oversized;
    WriteCompactSize(oversized, MAX_HEADERS_RESULTS + 1);
    BOOST_CHECK(node.ProcessMessage(NetMsgType::HEADERS, oversized) ==
                PeerMessagingState::Finished);
    BOOST_CHECK_GT(node.GetBan(), 0);
}

BOOST_AUTO_TEST_CASE(version_requires_the_local_genesis) {
    for (const size_t missing : {0U, 16U, 32U}) {
        CSeederNodeTest node(service, &addresses);
        auto version = VersionMessage(service, "/Lotus:2.0.0/");
        if (missing) {
            version.resize(version.size() - missing);
        } else {
            version[version.size() - 1] ^= std::byte{1};
        }
        BOOST_CHECK(node.ProcessMessage(NetMsgType::VERSION, version) ==
                    PeerMessagingState::Finished);
        BOOST_CHECK_GT(node.GetBan(), 0);
        BOOST_CHECK(node.GetMessages().empty());
    }
}

BOOST_AUTO_TEST_CASE(old_version_with_matching_genesis_ends_probe) {
    auto version = VersionMessage(service, "/Lotus:2.0.0/", 70017);
    BOOST_CHECK(test_node->ProcessMessage(NetMsgType::VERSION, version) ==
                PeerMessagingState::Finished);
    BOOST_CHECK_EQUAL(test_node->GetBan(), 0);
    BOOST_CHECK(test_node->GetMessages().empty());
}

BOOST_AUTO_TEST_CASE(oversized_subversion_fails_probe) {
    auto version = VersionMessage(service,
                                 std::string(MAX_SUBVERSION_LENGTH + 1, 'a'));
    BOOST_CHECK(test_node->ProcessMessage(NetMsgType::VERSION, version) ==
                PeerMessagingState::Finished);
    BOOST_CHECK_GT(test_node->GetBan(), 0);
}

BOOST_AUTO_TEST_CASE(addrv2_is_collected_only_after_genesis) {
    auto &node = *test_node;
    BeginGenesisProbe(node, service);
    auto genesis = HeadersMessage(Params().GenesisBlock().GetBlockHeader());
    BOOST_REQUIRE(node.ProcessMessage(NetMsgType::HEADERS, genesis) ==
                  PeerMessagingState::AwaitingMessages);
    const std::vector<CAddress> response(MAX_ADDR_TO_SEND, addresses.front());
    DataStream message;
    message << WithParams(CAddress::V2_NETWORK, response);
    BOOST_CHECK(node.ProcessMessage(NetMsgType::ADDRV2, message) ==
                PeerMessagingState::Finished);
    BOOST_CHECK_EQUAL(addresses.size(), ADDR_SOFT_CAP + 1);
}

BOOST_AUTO_TEST_CASE(verified_probe_without_address_request_finishes) {
    CSeederNodeTest node(service, nullptr);
    BeginGenesisProbe(node, service);
    auto reply = HeadersMessage(Params().GenesisBlock().GetBlockHeader());
    BOOST_CHECK(node.ProcessMessage(NetMsgType::HEADERS, reply) ==
                PeerMessagingState::Finished);
    BOOST_CHECK(node.IsCheckpointVerified());
    BOOST_CHECK_EQUAL(node.GetMessages().size(), 3U);
}

BOOST_AUTO_TEST_SUITE_END()
