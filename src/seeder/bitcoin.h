// Copyright (c) 2017-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SEEDER_BITCOIN_H
#define BITCOIN_SEEDER_BITCOIN_H

#include <chainparams.h>
#include <protocol.h>
#include <streams.h>
#include <util/time.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

static inline uint16_t GetDefaultPort() {
    return Params().GetDefaultPort();
}

// After the 1000th addr, the seeder will only add one more address per addr
// message.
static const unsigned int ADDR_SOFT_CAP = 1000;

enum class PeerMessagingState {
    AwaitingMessages,
    Finished,
};

class Sock;
class TransportDeserializer;

bool SeederV2GenesisMatches(const CBlockHeader &header,
                            const BlockHash &expected,
                            const lotus::v2::ChainId &chain_id);

class CSeederNode {
private:
    std::unique_ptr<Sock> sock;
    DataStream vSend{};
    int nVersion{0};
    std::string strSubVer;
    int nStartingHeight{0};
    std::vector<CAddress> *vAddr;
    int ban{0};
    CService you;
    ServiceFlags yourServices{ServiceFlags(NODE_NETWORK)};
    const BlockHash m_genesis;
    const lotus::v2::ChainId m_chain_id;
    bool m_verack_received{false};
    bool m_genesis_verified{false};

    std::chrono::seconds GetTimeout() { return you.IsTor() ? 120s : 30s; }

    bool Send();

    void PushVersion();

    PeerMessagingState ProcessMessages(TransportDeserializer &decoder,
                                       Span<const uint8_t> bytes);

protected:
    const DataStream &GetSendBuffer() const { return vSend; }
    PeerMessagingState ProcessMessage(std::string strCommand, DataStream &recv);

public:
    CSeederNode(const CService &ip, std::vector<CAddress> *vAddrIn);

    ~CSeederNode();

    bool Run();

    int GetBan() { return ban; }

    int GetClientVersion() { return nVersion; }

    std::string GetClientSubVersion() { return strSubVer; }

    int GetStartingHeight() { return nStartingHeight; }

    uint64_t GetServices() { return yourServices; }

    bool IsCheckpointVerified() const { return m_genesis_verified; }
};

#endif // BITCOIN_SEEDER_BITCOIN_H
