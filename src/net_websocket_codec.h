// Copyright (c) 2026 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_WEBSOCKET_CODEC_H
#define BITCOIN_NET_WEBSOCKET_CODEC_H

#include <net_receive_budget.h>
#include <net_websocket.h>
#include <net_zstd_dict.h>
#include <random.h>
#include <span.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

/**
 * RFC 6455 framing for P2P over WebSocket, without any I/O.
 *
 * One P2P chunk handed to EncodeMessage() becomes one binary message (one
 * frame), optionally zstd-compressed as negotiated (see P2PZstdSession).
 * Decode() turns received wire bytes back into P2P bytes, answering pings
 * and closes. Extensions (permessage-deflate) are not supported: connections
 * that negotiated them use the HTTP server's bridge instead. The only RSV
 * bit used is RSV2, for independent frames, part of the zstd modes (see
 * net_zstd_independent.h).
 */
/**
 * Empty a receive buffer. One that grew for a large message gives its memory
 * back: a peer that sent one multi-gigabyte block must not hold that much
 * for as long as it stays connected.
 */
inline void ClearReceiveBuffer(std::vector<uint8_t> &buffer) {
    if (buffer.capacity() > 64 * 1024) {
        std::vector<uint8_t>{}.swap(buffer);
    } else {
        buffer.clear();
    }
}

class WebSocketCodec {
public:
    enum class Role { CLIENT, SERVER };

    //! Bound wire bytes without reserving them; follows the peer's budget.
    uint64_t MaxWireMessageSize() const;
    //! Largest decoded message the peer may send now (its budget).
    uint64_t PlainMessageLimit() const;
    //! P2P_V2: smaller messages (pings, acks) go raw: compressing them costs
    //! time and saves next to nothing
    static constexpr size_t V2_COMPRESS_MIN = 64;
    //! P2P_V2: size of the length prefix of messages in the decoded stream
    static constexpr size_t V2_LENGTH_SIZE = 8;

    /**
     * `budget` bounds what the peer may send; without one the peer is held
     * to MAX_PROTOCOL_MESSAGE_LENGTH.
     */
    WebSocketCodec(Role role, P2PWebSocketCompression compression,
                   std::shared_ptr<const P2PReceiveBudget> budget = nullptr);

    bool IndependentFrames() const { return m_independent; }

    /**
     * Append an independent frame (see CompressP2PIndependent) as one RSV2
     * binary message. It neither uses nor changes the zstd stream's state.
     * Only with IndependentFrames() (the zstd modes).
     */
    void EncodeIndependent(Span<const uint8_t> frame,
                           std::vector<uint8_t> &out);

    /**
     * Append `payload` (P2P bytes) to `out` as one binary message. In P2P_V2
     * mode `payload` is one whole P2P message (id and payload), compressed or
     * not depending on what it is worth (see V2_COMPRESS_MIN).
     */
    void EncodeMessage(Span<const uint8_t> payload, std::vector<uint8_t> &out);

    /** Append a Close frame (once) */
    void EncodeClose(uint16_t code, std::vector<uint8_t> &out);

    /**
     * Whether a pong is owed. Decode() does not answer each ping: the answer
     * to the latest one stands for the earlier ones (RFC 6455 section
     * 5.5.3), so a peer that pings without reading costs one pong. None is
     * owed once Close is sent.
     */
    bool PongOwed() const { return m_pong_owed && !m_close_sent; }
    /** Append the owed pong, if any */
    void EncodePong(std::vector<uint8_t> &out);

    struct DecodeResult {
        //! Wire bytes consumed from the input
        size_t consumed{0};
        //! Set if the stream is invalid; the connection must be dropped
        std::optional<std::string> error;
    };

    /**
     * Decode complete frames from `in`. P2P bytes are appended to `plain`,
     * a close reply to `reply`; a ping makes a pong owed (PongOwed()). In
     * P2P_V2 mode each message is appended as its 8-byte little-endian
     * length and the message, so the P2P layer sees its boundaries.
     * Decoding stops once a message's worth (PlainMessageLimit()) has been
     * appended; complete frames may be left unconsumed.
     */
    DecodeResult Decode(Span<const uint8_t> in, std::vector<uint8_t> &plain,
                        std::vector<uint8_t> &reply);

    /** Whether `in` starts with at least one complete frame */
    static bool HasCompleteFrame(Span<const uint8_t> in);

    bool PeerClosed() const { return m_peer_closed; }
    bool CloseSent() const { return m_close_sent; }

    //! Bytes of wire frames produced / consumed (headers included)
    uint64_t WireBytesSent() const { return m_wire_sent; }
    uint64_t WireBytesRecv() const { return m_wire_recv; }
    //! Independent frames decoded
    uint64_t IndependentFramesRecv() const { return m_independent_recv; }
    uint64_t IndependentFramesSent() const { return m_independent_sent; }

private:
    std::shared_ptr<const P2PReceiveBudget> m_budget;
    void AppendFrame(uint8_t opcode, Span<const uint8_t> payload,
                     std::vector<uint8_t> &out, uint8_t rsv = 0);
    std::optional<std::string> FinishMessage(std::vector<uint8_t> &plain);

    const Role m_role;
    const P2PWebSocketCompression m_compression;
    const bool m_independent;
    std::unique_ptr<P2PZstdSession> m_zstd;
    FastRandomContext m_rng;

    //! Fragments of the message being received
    std::vector<uint8_t> m_message;
    bool m_in_message{false};
    //! The message being received is an independent (RSV2) frame
    bool m_message_independent{false};
    //! P2P_V2: the message being received is compressed (RSV1)
    bool m_message_compressed{false};
    bool m_peer_closed{false};
    bool m_close_sent{false};
    //! The latest ping's payload, while its pong is owed
    std::vector<uint8_t> m_pong;
    bool m_pong_owed{false};
    uint64_t m_wire_sent{0};
    uint64_t m_wire_recv{0};
    uint64_t m_independent_recv{0};
    uint64_t m_independent_sent{0};
    std::vector<uint8_t> m_scratch;
};

#endif // BITCOIN_NET_WEBSOCKET_CODEC_H
