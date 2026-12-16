// Copyright (c) 2017-2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <seeder/bitcoin.h>

#include <clientversion.h>
#include <common/args.h>
#include <config.h>
#include <net.h>
#include <net_processing.h>
#include <net_websocket.h>
#include <netbase.h>
#include <netmessagemaker.h>
#include <node/protocol_version.h>
#include <primitives/block.h>
#include <serialize.h>
#include <util/sock.h>
#include <util/threadinterrupt.h>

#include <array>
#include <cerrno>

namespace {
constexpr uint64_t BITCOIN_SEED_NONCE{0x0539a019ca550825ULL};
constexpr int BAD_PEER_BAN{100000};

template <typename... Args>
void WriteMessage(DataStream &stream, const char *command, Args &&...args) {
    auto message = NetMsg::Make(command, std::forward<Args>(args)...);
    std::vector<uint8_t> header;
    P2PV2TransportSerializer{}.prepareForTransport(GetConfig(), message,
                                                  header);
    stream.write(MakeByteSpan(header));
    if (message.PayloadSize() != 0) {
        stream.write(MakeByteSpan(message.Payload()));
    }
}

std::unique_ptr<Sock> DialSeederPeer(const CService &peer) {
    if (!peer.IsValid() || (peer.IsWSS() && !peer.IsDialableWSS())) {
        return nullptr;
    }
    const auto dialer = GetWebSocketDialer();
    if (!dialer) {
        return nullptr;
    }
    const bool tls = peer.IsRoutable() && !peer.IsTor();
    const auto url = ParseWebSocketURL(
        peer.IsWSS() ? WebSocketURLForAddress(peer)
                     : (tls ? "wss://" : "ws://") + peer.ToStringAddrPort() +
                           P2P_WEBSOCKET_PATH);
    if (!url) {
        return nullptr;
    }

    Proxy proxy;
    std::unique_ptr<Sock> tcp;
    bool proxy_failed{false};
    if (peer.IsWSS()) {
        if (GetNameProxy(proxy)) {
            tcp = ConnectThroughProxy(proxy, url->host, url->port,
                                      proxy_failed);
        } else if (const auto address = Lookup(url->host, url->port, fNameLookup)) {
            if (GetProxy(address->GetNetwork(), proxy)) {
                tcp = ConnectThroughProxy(proxy, address->ToStringAddr(),
                                          address->GetPort(), proxy_failed);
            } else {
                tcp = ConnectDirectly(*address, false);
            }
        }
    } else if (GetProxy(peer.GetNetwork(), proxy)) {
        tcp = ConnectThroughProxy(proxy, peer.ToStringAddr(), peer.GetPort(),
                                  proxy_failed);
    } else {
        tcp = ConnectDirectly(peer, false);
    }
    if (!tcp) {
        return nullptr;
    }
    CThreadInterrupt interrupt;
    auto result = dialer(std::move(tcp), *url, interrupt);
    if (!result || !result->info ||
        result->info->compression != P2PWebSocketCompression::P2P_V2) {
        return nullptr;
    }
    return std::move(result->sock);
}
} // namespace

bool SeederGenesisMatches(const CBlockHeader &header,
                            const BlockHash &expected,
                            const lotus::v2::ChainId &chain_id) {
    if (expected.IsNull() ||
        header.nHeaderVersion != lotus::v2::kHeaderVersion ||
        header.nHeight != 0 || !header.hashPrevBlock.IsNull()) {
        return false;
    }
    const ScopedV2ChainId use_profile{chain_id};
    return header.GetHash() == expected;
}

CSeederNode::CSeederNode(const CService &ip, std::vector<CAddress> *addresses)
    : vAddr(addresses), you(ip), m_genesis(Params().GetConsensus().hashGenesisBlock),
      m_chain_id(Params().V2ChainId()) {}

CSeederNode::~CSeederNode() = default;

bool CSeederNode::Send() {
    if (vSend.empty()) {
        return true;
    }
    const auto sent = sock->Send(vSend.data(), vSend.size(), 0);
    if (sent < 0) {
        return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
    }
    if (sent == 0) {
        return false;
    }
    vSend.ignore(sent);
    return true;
}

void CSeederNode::PushVersion() {
    const std::string client_name = gArgs.GetArg("-uaclientname", CLIENT_NAME);
    const std::string client_version =
        gArgs.GetArg("-uaclientversion", FormatVersion(CLIENT_VERSION));
    WriteMessage(vSend, NetMsgType::VERSION, PROTOCOL_VERSION, uint64_t{0},
                 GetTime(), uint64_t{NODE_NETWORK},
                 WithParams(CNetAddr::V1, you), uint64_t{0},
                 WithParams(CNetAddr::V1, CService{}), BITCOIN_SEED_NONCE,
                 FormatUserAgent(client_name, client_version, {"seeder"}),
                 int32_t{0}, uint8_t{0}, uint64_t{0}, m_genesis);
}

PeerMessagingState CSeederNode::ProcessMessage(std::string command,
                                              DataStream &recv) {
    try {
        if (command == NetMsgType::VERSION) {
            if (nVersion != 0) {
                return PeerMessagingState::Finished;
            }
            int64_t time;
            uint64_t services;
            CService addr_me;
            recv >> nVersion >> services >> time;
            if (nVersion < MIN_PEER_PROTO_VERSION) {
                return PeerMessagingState::Finished;
            }
            yourServices = ServiceFlags(services);
            recv.ignore(8);
            recv >> WithParams(CNetAddr::V1, addr_me);
            recv.ignore(26);
            uint64_t nonce;
            recv >> nonce >> LIMITED_STRING(strSubVer, MAX_SUBVERSION_LENGTH);
            recv >> nStartingHeight;
            bool relay{false};
            uint64_t extra_entropy{0};
            BlockHash peer_genesis;
            recv >> relay >> extra_entropy >> peer_genesis;
            if (peer_genesis != m_genesis) {
                ban = BAD_PEER_BAN;
                return PeerMessagingState::Finished;
            }
            WriteMessage(vSend, NetMsgType::VERACK);
            WriteMessage(vSend, NetMsgType::SENDADDRV2);
        } else if (command == NetMsgType::VERACK) {
            if (nVersion == 0 || m_verack_received || !recv.empty()) {
                return PeerMessagingState::Finished;
            }
            m_verack_received = true;
            // An empty locator asks for the exact stop header itself.
            WriteMessage(vSend, NetMsgType::GETHEADERS, CBlockLocator{},
                         m_genesis);
        } else if (command == NetMsgType::HEADERS && m_verack_received &&
                   !m_genesis_verified) {
            const auto count = ReadCompactSize(recv);
            if (count > MAX_HEADERS_RESULTS) {
                ban = BAD_PEER_BAN;
                return PeerMessagingState::Finished;
            }
            if (count != 1) {
                return PeerMessagingState::AwaitingMessages;
            }
            CBlockHeader header;
            recv >> header;
            if (!recv.empty()) {
                ban = BAD_PEER_BAN;
                return PeerMessagingState::Finished;
            }
            // Peers can announce tip headers before our probe response.
            if (header.nHeight != 0) {
                return PeerMessagingState::AwaitingMessages;
            }
            if (!SeederGenesisMatches(header, m_genesis, m_chain_id)) {
                ban = BAD_PEER_BAN;
                return PeerMessagingState::Finished;
            }
            m_genesis_verified = true;
            if (!vAddr) {
                return PeerMessagingState::Finished;
            }
            WriteMessage(vSend, NetMsgType::GETADDR);
        } else if ((command == NetMsgType::ADDR || command == NetMsgType::ADDRV2)
                   && m_genesis_verified && vAddr) {
            const auto count = ReadCompactSize(recv);
            if (count > MAX_ADDR_TO_SEND) {
                ban = BAD_PEER_BAN;
                return PeerMessagingState::Finished;
            }
            const auto &params = command == NetMsgType::ADDRV2
                                     ? CAddress::V2_NETWORK
                                     : CAddress::V1_NETWORK;
            const auto now = Now<NodeSeconds>();
            std::vector<CAddress> addresses;
            addresses.reserve(count);
            for (uint64_t i = 0; i < count; ++i) {
                CAddress address;
                recv >> WithParams(params, address);
                if (address.nTime <= NodeSeconds{100000000s} ||
                    address.nTime > now + 10min) {
                    address.nTime = now - 5 * 24h;
                }
                if (address.nTime > now - 7 * 24h &&
                    vAddr->size() + addresses.size() <= ADDR_SOFT_CAP) {
                    addresses.push_back(std::move(address));
                }
            }
            if (!recv.empty()) {
                ban = BAD_PEER_BAN;
                return PeerMessagingState::Finished;
            }
            vAddr->insert(vAddr->end(), addresses.begin(), addresses.end());
            if (count > 1 || vAddr->size() > ADDR_SOFT_CAP) {
                return PeerMessagingState::Finished;
            }
        }
        return PeerMessagingState::AwaitingMessages;
    } catch (const std::ios_base::failure &) {
        ban = BAD_PEER_BAN;
        return PeerMessagingState::Finished;
    }
}

PeerMessagingState CSeederNode::ProcessMessages(TransportDeserializer &decoder,
                                               Span<const uint8_t> bytes) {
    while (!bytes.empty()) {
        if (decoder.Read(GetConfig(), bytes) <= 0) {
            ban = BAD_PEER_BAN;
            return PeerMessagingState::Finished;
        }
        if (decoder.Complete()) {
            bool rejected{false};
            auto message = decoder.GetMessage(NodeClock::now(), rejected);
            if (rejected) {
                ban = BAD_PEER_BAN;
                return PeerMessagingState::Finished;
            }
            if (ProcessMessage(std::move(message.m_type), message.m_recv) ==
                PeerMessagingState::Finished) {
                return PeerMessagingState::Finished;
            }
        }
    }
    return PeerMessagingState::AwaitingMessages;
}

bool CSeederNode::Run() {
    sock = DialSeederPeer(you);
    if (!sock) {
        return false;
    }
    PushVersion();
    P2PV2TransportDeserializer decoder(GetConfig(), 0);
    const auto deadline = SteadyClock::now() + GetTimeout();
    while (SteadyClock::now() < deadline && Send()) {
        const auto pending = sock->PendingEvents();
        const auto send_ready = !vSend.empty() && !sock->SendBlockedByTransport()
                                    ? Sock::SEND : Sock::Event{0};
        if (!sock->HasBufferedRecv()) {
            Sock::Event events{0};
            const auto wait = std::chrono::ceil<std::chrono::milliseconds>(
                deadline - SteadyClock::now());
            if (wait <= 0ms || !sock->Wait(wait, Sock::RECV | pending | send_ready, &events)
                || events == 0) {
                break;
            }
            if ((events & pending) && !sock->FlushPending()) {
                break;
            }
            if (!(events & Sock::RECV) && !sock->HasBufferedRecv()) {
                continue;
            }
        }
        std::array<uint8_t, 64 * 1024> bytes;
        const auto read = sock->Recv(bytes.data(), bytes.size(), 0);
        if (read < 0 &&
            (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            continue;
        }
        if (read <= 0 ||
            ProcessMessages(decoder, Span<const uint8_t>{bytes}.first(read)) ==
                PeerMessagingState::Finished) {
            break;
        }
    }
    sock.reset();
    return m_genesis_verified && ban == 0;
}
