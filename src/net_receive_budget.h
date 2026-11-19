// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_RECEIVE_BUDGET_H
#define BITCOIN_NET_RECEIVE_BUDGET_H

#include <protocol.h>
#include <util/time.h>

#include <atomic>
#include <chrono>
#include <cstdint>

/**
 * The largest message one peer may send this node now, shared by the peer's
 * deserializer (through SolicitedReplies, which sets it) and its transport
 * (WebSocket, QUIC), which bounds wire and decompressed bytes by it before a
 * message reaches the deserializer.
 *
 * It is MAX_PROTOCOL_MESSAGE_LENGTH while the node awaits no reply from the
 * peer, and the largest outstanding request's reply bound while it does
 * (large-block transfer design §6.3 and §8). It is never node-wide: a
 * request to one peer does not raise another peer's bound.
 */
class P2PReceiveBudget {
public:
    //! Largest payload the peer may send now.
    uint64_t PayloadLimit() const { return m_payload.load(); }
    //! Largest message, header and payload, the peer may send now.
    uint64_t MessageLimit() const {
        return PayloadLimit() + CMessageHeader::HEADER_SIZE;
    }
    void SetPayloadLimit(uint64_t payload) { m_payload.store(payload); }

    /**
     * A transport that receives a whole message before the deserializer
     * reads its header (QUIC) counts each large one from its first bytes,
     * admitted by the budget then, until the deserializer reads its header
     * and holds its grant (LargeMessageHeaderRead) or it turns out small
     * (FrameDecoded). While any is counted no grant expires, for at most a
     * download timeout from the first (SolicitedReplies::Expire), so a
     * message admitted in time is not refused because a deadline passes
     * while its bytes arrive, and a peer that trickles one cannot keep its
     * grants.
     */
    void LargeMessageStarted() {
        if (m_in_transit.load() == 0) {
            m_since.store(GetTime<std::chrono::microseconds>().count());
        }
        ++m_in_transit;
    }
    void LargeMessageHeaderRead() { Decrement(); }
    uint32_t LargeMessagesInTransit() const { return m_in_transit.load(); }
    //! When the count last rose from zero.
    std::chrono::microseconds LargeMessagesInTransitSince() const {
        return std::chrono::microseconds{m_since.load()};
    }
    /**
     * A frame the transport counted (`counted`, from its length) or not has
     * been decoded into a message with this payload: keep counted exactly
     * the messages the deserializer will hold a grant for, those above
     * MAX_PROTOCOL_MESSAGE_LENGTH, so each LargeMessageHeaderRead matches
     * one of them. A counted frame may decode small, and an uncounted
     * (compressed) one large.
     */
    void FrameDecoded(bool counted, uint64_t payload) {
        const bool large{payload > MAX_PROTOCOL_MESSAGE_LENGTH};
        if (counted && !large) {
            Decrement();
        } else if (!counted && large) {
            LargeMessageStarted();
        }
    }

private:
    void Decrement() {
        uint32_t n{m_in_transit.load()};
        while (n > 0 && !m_in_transit.compare_exchange_weak(n, n - 1)) {
        }
    }

    std::atomic<uint64_t> m_payload{MAX_PROTOCOL_MESSAGE_LENGTH};
    std::atomic<uint32_t> m_in_transit{0};
    std::atomic<int64_t> m_since{0};
};

#endif // BITCOIN_NET_RECEIVE_BUDGET_H
