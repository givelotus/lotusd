// Copyright (c) 2026 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_WEBSOCKET_H
#define BITCOIN_NET_WEBSOCKET_H

#include <net_receive_budget.h>
#include <netaddress.h>
#include <util/sock.h>
#include <util/threadinterrupt.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

/**
 * P2P over WebSocket (/p2p/ws).
 *
 * The unchanged 24-byte-header P2P wire format is carried in binary WebSocket
 * messages. CConnman sees an ordinary stream socket: one end of a local
 * socketpair whose other end is pumped to/from the WebSocket by the HTTP
 * server's I/O threads. This header has no Boost/OpenSSL/zstd dependency so
 * it can be used by net.cpp in every library that compiles it.
 */

//! URI path of the P2P WebSocket endpoint on the RPC/HTTP port
static const char *const P2P_WEBSOCKET_PATH = "/p2p/ws";
static_assert(std::string_view{"/p2p/ws"} == P2P_WSS_DEFAULT_PATH);
//! Accept P2P connections over WebSocket (-p2pwslisten): on the P2P port,
//! -publicbind listeners and the RPC/HTTP port
static const bool DEFAULT_P2P_WEBSOCKET = true;
//! -p2prequiretls default: accept WebSocket P2P peers without TLS too
static const bool DEFAULT_P2P_REQUIRE_TLS = false;
//! -p2pporthandshaketimeout default: how long a connection on the P2P port
//! has to show what it speaks and, for WebSocket, to finish its upgrade
static constexpr std::chrono::seconds DEFAULT_P2P_PORT_HANDSHAKE_TIMEOUT{10};
//! P2P port connections identified as HTTP/TLS and not yet upgraded to
//! WebSocket, at most: in all, and from one address. (Before that, they are
//! inbound P2P connections, under the usual limits and eviction.)
static constexpr size_t MAX_P2P_PORT_PENDING{64};
static constexpr size_t MAX_P2P_PORT_PENDING_PER_ADDR{8};
//! Sec-WebSocket-Protocol tokens, in order of preference
static const char *const P2P_WS_PROTOCOL_ZSTD_DICT = "p2p-zstd-v1";
/**
 * Lotus v2 P2P over WebSocket: one P2P message per WebSocket message, as a
 * 1-byte message id (0: followed by a 1-byte length and the message type
 * name) and the payload, without network magic or checksum (TLS and the
 * WebSocket length frame it). RSV1 marks a message compressed with the
 * connection's zstd stream (with the P2P dictionary); clear, it is raw.
 */
static const char *const P2P_WS_PROTOCOL_V2 = "p2p-v2";
static const char *const P2P_WS_PROTOCOL_ZSTD = "p2p-zstd";

/** How P2P bytes are compressed inside WebSocket messages */
enum class P2PWebSocketCompression : uint8_t {
    //! Plain binary messages
    NONE,
    //! RFC 7692 permessage-deflate negotiated by the WebSocket layer
    PERMESSAGE_DEFLATE,
    //! One zstd stream per direction, flushed after each message
    ZSTD,
    //! As ZSTD, primed with the prebaked P2P dictionary (P2P_ZSTD_DICT_V1)
    ZSTD_DICT,
    //! Lotus v2 framing (P2P_WS_PROTOCOL_V2): per-message compression
    P2P_V2,
};

std::string P2PWebSocketCompressionName(P2PWebSocketCompression c);

/**
 * Largest plain P2P message a transport frames, envelope included: what the
 * u32 message length allows. Bounds what this node sends. What a peer may
 * send is its own P2PReceiveBudget.
 */
uint64_t GetP2PWebSocketMessageSizeLimit();
/**
 * The most a p2p-v2 message may decode to, from its first decoded bytes (the
 * message id, or a zero id and the message name): the payload limit of that
 * message type, CMessageHeader::GetMaxPayloadSize, plus the id or name.
 * Until the bytes name a type, and for a type this node does not know, the
 * limit is MAX_PROTOCOL_MESSAGE_LENGTH. Decoders ask this before they make
 * room for a message, so only a block-sized type can expand to a block.
 */
uint64_t GetP2PWebSocketMessageSizeLimit(Span<const uint8_t> v2_prefix);

/**
 * Shared between a CNode and the WebSocket bridge feeding it. The bridge
 * updates the counters; RPC reads them.
 */
struct WebSocketTransportInfo {
    bool tls{false};
    P2PWebSocketCompression compression{P2PWebSocketCompression::NONE};
    //! Independent (compress-once, RSV2) frames carried in each direction,
    //! zstd modes only
    std::atomic<uint64_t> independent_frames_sent{0};
    std::atomic<uint64_t> independent_frames_recv{0};
    //! Bytes of P2P data (uncompressed) carried in each direction
    std::atomic<uint64_t> payload_bytes_sent{0};
    std::atomic<uint64_t> payload_bytes_recv{0};
    //! WebSocket frame bytes (headers + possibly compressed payload), before
    //! TLS record overhead
    std::atomic<uint64_t> wire_bytes_sent{0};
    std::atomic<uint64_t> wire_bytes_recv{0};
    //! SHA-256 fingerprint of the peer's TLS certificate, if any
    std::string peer_cert_fingerprint_hex;
    //! base64url SHA-256 of the peer's public key (SPKI), if any
    std::string peer_spki;
    //! ALPN protocol agreed in the TLS handshake, if any
    std::string alpn;
    //! The peer's key matched a configured pin (outbound) or a
    //! -p2pwebsocketpeer entry (inbound)
    bool pinned{false};
    //! Bounds what this peer may send; its node's SolicitedReplies sets it.
    //! Chosen before the transport starts, not replaced after.
    std::shared_ptr<P2PReceiveBudget> receive_budget{
        std::make_shared<P2PReceiveBudget>()};
};

/** Node-wide totals over all P2P WebSocket connections */
struct WebSocketTransportTotals {
    std::atomic<uint64_t> payload_bytes_sent{0};
    std::atomic<uint64_t> payload_bytes_recv{0};
    std::atomic<uint64_t> wire_bytes_sent{0};
    std::atomic<uint64_t> wire_bytes_recv{0};
};
WebSocketTransportTotals &GetWebSocketTransportTotals();

/** A ws:// or wss:// P2P peer URL */
struct ParsedWebSocketURL {
    bool tls{false};
    std::string host;
    uint16_t port{0};
    //! Value of the Host header: host:port, with [] around IPv6 literals
    std::string authority;
    //! Request target, "/p2p/ws" if the URL has no path
    std::string target;
    //! Required SHA-256 of the server's public key (from "#spki=")
    std::optional<std::vector<unsigned char>> spki_pin;
    //! Upgrade token (from "?token="), sent as Authorization: Bearer
    std::string token;
};

/**
 * Parse ws://host[:port][/path][?token=<t>][#spki=<pin>] (default port 80)
 * or wss:// (443). A pin (see DecodeSpkiPin) is only meaningful for wss://.
 * The token is removed from the request target and sent as a header, so it
 * does not appear in request logs.
 */
std::optional<ParsedWebSocketURL> ParseWebSocketURL(std::string_view url);

/** Whether a string is usable as an upgrade token ([A-Za-z0-9._~-]) */
bool IsValidWebSocketToken(std::string_view token);

/** The URL with any upgrade token replaced by "***", for logging */
std::string RedactWebSocketURL(std::string_view url);

/** Encode a public key hash as an unpadded base64url pin */
std::string EncodeSpkiPin(Span<const unsigned char> sha256);

/** Decode a pin (base64url or base64, with or without padding) */
std::optional<std::vector<unsigned char>> DecodeSpkiPin(std::string_view pin);

/** An established outbound P2P WebSocket */
struct WebSocketDialResult {
    //! A WebSocketSock on the connection, for CNode
    std::unique_ptr<Sock> sock;
    std::shared_ptr<WebSocketTransportInfo> info;
};

/**
 * Turns a connected TCP socket (direct or through a proxy) into a P2P
 * WebSocket: TLS for wss:// and the WebSocket upgrade, blocking with an
 * internal timeout. Provided by the node (net_websocket.cpp).
 */
using WebSocketDialer = std::function<std::optional<WebSocketDialResult>(
    std::unique_ptr<Sock> &&tcp, const ParsedWebSocketURL &url,
    CThreadInterrupt &interrupt)>;
void SetWebSocketDialer(WebSocketDialer dialer);
WebSocketDialer GetWebSocketDialer();

/** Whether a -addnode/-connect string is a ws:// or wss:// URL */
bool IsWebSocketURL(std::string_view str);

/** The URL dialed for a dialable NET_WSS address: wss://<name>:<port><path> */
std::string WebSocketURLForAddress(const CService &addr);

/** Size of a WebSocket frame header for a payload of this size */
constexpr uint64_t WebSocketFrameHeaderSize(uint64_t payload_size,
                                            bool masked) {
    return 2 +
           (payload_size > 65535 ? 8
            : payload_size > 125 ? 2
                                 : 0) +
           (masked ? 4 : 0);
}

#endif // BITCOIN_NET_WEBSOCKET_H
