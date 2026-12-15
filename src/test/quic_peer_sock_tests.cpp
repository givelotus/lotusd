// Copyright (c) 2026 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>
#include <crypto/common.h>
#include <net_quic/quic_peer_sock.h>
#include <net_websocket.h>
#include <net_receive_budget.h>
#include <net_zstd_dict.h>
#include <net_zstd_independent.h>
#include <protocol.h>
#include <test/util/setup_common.h>

#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

namespace {
std::vector<uint8_t> Message(const char *type, size_t payload = 0) {
    std::vector<uint8_t> msg(CMessageHeader::HEADER_SIZE + payload, 0);
    std::memcpy(msg.data() + CMessageHeader::MESSAGE_START_SIZE, type,
                std::strlen(type));
    WriteLE64(msg.data() + CMessageHeader::MESSAGE_SIZE_OFFSET, payload);
    return msg;
}
struct Peer {
    std::shared_ptr<QuicPeerChannel> channel;
    std::unique_ptr<QuicPeerSock> sock;
    explicit Peer(uint64_t receive_limit = QuicPeerChannel::RX_QUEUE_LIMIT) {
        int fds[2];
        BOOST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        channel = std::make_shared<QuicPeerChannel>(
            fds[1], std::make_shared<QuicTransportInfo>(), [] {},
            receive_limit);
        sock = std::make_unique<QuicPeerSock>(fds[0], channel, false);
    }
    void Receive(StreamClass cls, const std::vector<uint8_t> &msg) {
        BOOST_REQUIRE(channel->PushRx({cls, quic_frame::FLAG_RAW, msg,
                                       quic_frame::HEADER_SIZE + msg.size()}));
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(quic_peer_sock_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(configured_receive_threshold_and_frame_cap) {
    Peer p{40};
    p.Receive(StreamClass::CONTROL, Message("version"));
    BOOST_CHECK(p.channel->RxHasRoom());
    p.Receive(StreamClass::CONTROL, Message("verack"));
    BOOST_CHECK(!p.channel->RxHasRoom());
    BOOST_REQUIRE(p.channel->PopRx(true));
    BOOST_CHECK(p.channel->RxHasRoom());
    BOOST_CHECK(p.channel->credit_wanted);
    Peer small{0};
    BOOST_CHECK(small.channel->RxHasRoom());
    small.Receive(StreamClass::CONTROL, Message("version"));
    BOOST_CHECK(!small.channel->RxHasRoom());
    BOOST_REQUIRE(small.channel->PopRx(true));
    BOOST_CHECK(small.channel->RxHasRoom());

    Peer bounded;
    for (size_t i{0}; i < QuicPeerChannel::MAX_PENDING_RX_FRAMES; ++i) {
        BOOST_REQUIRE(
            bounded.channel->PushRx({StreamClass::CONTROL, 0, {}, 5}));
    }
    BOOST_CHECK(!bounded.channel->PushRx({StreamClass::CONTROL, 0, {}, 5}));
    BOOST_CHECK_EQUAL(bounded.channel->RxBuffered(),
                      5 * QuicPeerChannel::MAX_PENDING_RX_FRAMES);
}

BOOST_AUTO_TEST_CASE(large_frame_followed_by_fragmented_frame) {
    StreamFramer encoder{false};
    const auto first{Message("block", 1024 * 1024)};
    const auto second{Message("ping", 8)};
    auto bytes{encoder.Encode(StreamClass::BLOCK, first)};
    const auto tail{encoder.Encode(StreamClass::CONTROL, second)};
    bytes.insert(bytes.end(), tail.begin(), tail.begin() + 2);
    FrameReassembler reassembler;
    std::vector<FrameReassembler::Frame> frames;
    BOOST_REQUIRE(reassembler.Feed(bytes, frames, quic_frame::MaxFrameLength()));
    BOOST_REQUIRE_EQUAL(frames.size(), 1U);
    BOOST_CHECK(frames[0].body == first);
    BOOST_CHECK_EQUAL(reassembler.Buffered(), 2U);
    BOOST_REQUIRE(reassembler.Feed(Span{tail}.subspan(2), frames, quic_frame::MaxFrameLength()));
    BOOST_REQUIRE_EQUAL(frames.size(), 2U);
    BOOST_CHECK(frames[1].body == second);
    BOOST_CHECK_EQUAL(reassembler.Buffered(), 0U);
}

BOOST_AUTO_TEST_CASE(frame_roundtrips_and_fragmentation) {
    StreamFramer encoder, decoder;
    for (const auto cls : ALL_STREAM_CLASSES) {
        for (const size_t size :
             {size_t{24}, size_t{1024}, size_t{65536}, size_t{1024}}) {
            std::vector<uint8_t> input(size, 0x42);
            const auto encoded{encoder.Encode(cls, input)};
            FrameReassembler reassembler;
            std::vector<FrameReassembler::Frame> frames;
            for (const auto byte : encoded) {
                BOOST_REQUIRE(reassembler.Feed({&byte, 1}, frames, quic_frame::MaxFrameLength()));
            }
            BOOST_REQUIRE_EQUAL(frames.size(), 1);
            BOOST_CHECK_EQUAL(reassembler.Buffered(), 0);
            BOOST_CHECK_EQUAL(frames[0].wire_size, encoded.size());
            BOOST_CHECK_EQUAL(frames[0].flags,
                              size < 64      ? quic_frame::FLAG_RAW
                              : size < 65536 ? quic_frame::FLAG_STREAM
                                             : quic_frame::FLAG_INDEPENDENT);
            std::vector<uint8_t> output;
            std::string error;
            BOOST_REQUIRE(decoder.Decode(cls, frames[0].flags, frames[0].body,
                                         output, error, GetP2PMessageFramingLimit()));
            BOOST_CHECK(output == input);
        }
    }
}

BOOST_AUTO_TEST_CASE(reject_invalid_frames) {
    FrameReassembler reassembler;
    std::vector<FrameReassembler::Frame> frames;
    uint8_t length[quic_frame::LENGTH_SIZE]{};
    BOOST_CHECK(!reassembler.Feed(length, frames, quic_frame::MaxFrameLength()));
    FrameReassembler oversized;
    const uint64_t bound{quic_frame::MaxFrameLength(MAX_PROTOCOL_MESSAGE_LENGTH)};
    WriteLE64(length, bound + 1);
    BOOST_CHECK(!oversized.Feed(length, frames, bound));
    StreamFramer decoder;
    std::vector<uint8_t> output;
    std::string error;
    BOOST_CHECK(!decoder.Decode(StreamClass::CONTROL, 3, {}, output, error, GetP2PMessageFramingLimit()));
    BOOST_CHECK(!decoder.Decode(
        StreamClass::CONTROL, quic_frame::FLAG_INDEPENDENT, {}, output, error, GetP2PMessageFramingLimit()));
}

// Frames and decoded messages are bounded by the peer's own budget, and a
// frame's declared size is never allocated ahead of its content.
BOOST_AUTO_TEST_CASE(frames_follow_the_peer_budget) {
    const uint64_t unsolicited{MAX_PROTOCOL_MESSAGE_LENGTH +
                               CMessageHeader::HEADER_SIZE};
    // A frame length over the peer's bound is refused when it is read.
    {
        FrameReassembler reassembler;
        std::vector<FrameReassembler::Frame> frames;
        uint8_t length[quic_frame::LENGTH_SIZE];
        WriteLE64(length, quic_frame::MaxFrameLength(unsolicited) + 1);
        BOOST_CHECK(!reassembler.Feed(length, frames,
                                      quic_frame::MaxFrameLength(unsolicited)));
        FrameReassembler granted;
        BOOST_CHECK(granted.Feed(length, frames, quic_frame::MaxFrameLength()));
    }
    // RLE bomb: a zstd stream frame decoding past the bound is refused.
    {
        // The encoder sends large messages as independent frames; a peer
        // can still put one on the class's stream context.
        P2PZstdSession sender{/*use_dict=*/true};
        std::vector<uint8_t> body;
        sender.CompressFrame(std::vector<uint8_t>(unsolicited + 1, 0), body);
        BOOST_CHECK_LT(body.size(), 100000U);
        StreamFramer decoder;
        std::vector<uint8_t> output;
        std::string error;
        BOOST_CHECK(!decoder.Decode(StreamClass::BLOCK, quic_frame::FLAG_STREAM,
                                    body, output, error, unsolicited));
        BOOST_CHECK_LE(output.size(), unsolicited);
    }
    // An independent frame declaring more than it carries.
    {
        const uint32_t declared{MAX_PROTOCOL_MESSAGE_LENGTH};
        std::vector<uint8_t> body{0x28, 0xB5, 0x2F, 0xFD, 0x80, 0x50};
        for (int i = 0; i < 4; ++i) {
            body.push_back(uint8_t(declared >> (8 * i)));
        }
        body.insert(body.end(), {0x09, 0x00, 0x00, 0x42});
        StreamFramer decoder;
        std::vector<uint8_t> output;
        std::string error;
        BOOST_CHECK(!decoder.Decode(StreamClass::BLOCK,
                                    quic_frame::FLAG_INDEPENDENT, body, output,
                                    error, unsolicited));
        BOOST_CHECK_LT(output.capacity(), declared / 2);
    }
}

// A stream frame stops decoding as soon as its output passes the limit: the
// rest of a small frame that would expand to gigabytes is never decoded.
// The frame ends in a corrupt block, so decoding to its end would fail on
// that instead of the limit.
BOOST_AUTO_TEST_CASE(stream_frame_stops_decoding_at_the_limit) {
    const uint64_t unsolicited{MAX_PROTOCOL_MESSAGE_LENGTH +
                               CMessageHeader::HEADER_SIZE};
    P2PZstdSession sender{/*use_dict=*/true};
    std::vector<uint8_t> body;
    sender.CompressFrame(std::vector<uint8_t>(64 << 20, 0), body);
    BOOST_CHECK_LT(body.size(), 64U << 10);
    // A reserved block type: zstd refuses it when it gets there.
    body.insert(body.end(), {0x06, 0x00, 0x00});
    StreamFramer decoder;
    std::vector<uint8_t> output;
    std::string error;
    BOOST_CHECK(!decoder.Decode(StreamClass::BLOCK, quic_frame::FLAG_STREAM,
                                body, output, error, unsolicited));
    BOOST_CHECK_MESSAGE(error.find("too large") != std::string::npos, error);
    BOOST_CHECK_LE(output.size(), unsolicited);
}

// A frame's length is 64-bit: a frame of 4 GiB or more is admitted when the
// peer's bound allows it, and refused when it does not. Only the length is
// fed, and a length reserves nothing.
BOOST_AUTO_TEST_CASE(frame_length_is_64_bit) {
    BOOST_CHECK_EQUAL(quic_frame::LENGTH_SIZE, 8U);
    BOOST_CHECK_EQUAL(quic_frame::HEADER_SIZE, 9U);
    const uint64_t granted{(uint64_t{5} << 32) + CMessageHeader::HEADER_SIZE};
    const uint64_t bound{quic_frame::MaxFrameLength(granted)};
    BOOST_CHECK_GT(bound, uint64_t{5} << 32);
    // The bound of the largest message saturates.
    BOOST_CHECK_EQUAL(
        quic_frame::MaxFrameLength(std::numeric_limits<uint64_t>::max()),
        std::numeric_limits<uint64_t>::max());
    uint8_t length[quic_frame::LENGTH_SIZE];
    std::vector<FrameReassembler::Frame> frames;
    WriteLE64(length, bound);
    FrameReassembler admitted;
    BOOST_CHECK(admitted.Feed(length, frames, bound, granted));
    BOOST_CHECK_EQUAL(admitted.PendingFrameLength(), bound);
    BOOST_CHECK(frames.empty());
    WriteLE64(length, bound + 1);
    FrameReassembler refused;
    BOOST_CHECK(!refused.Feed(length, frames, bound, granted));
    // The same length is refused by a peer that asked for nothing.
    const uint64_t unsolicited{quic_frame::MaxFrameLength(
        MAX_PROTOCOL_MESSAGE_LENGTH + CMessageHeader::HEADER_SIZE)};
    WriteLE64(length, bound);
    FrameReassembler unasked;
    BOOST_CHECK(!unasked.Feed(length, frames, unsolicited));
}

// A session's receive bound adds a frame length to the node's threshold and
// window. With an unbounded grant that length is the largest 64-bit value:
// the bound saturates instead of wrapping to a few tens of MiB, which would
// refuse a large solicited block as it arrived.
BOOST_AUTO_TEST_CASE(session_receive_limit_saturates) {
    constexpr uint64_t MAX{std::numeric_limits<uint64_t>::max()};
    const uint64_t threshold{8 << 20};
    const uint64_t window{32 << 20};
    const uint64_t frame{quic_frame::MaxFrameLength(
        MAX_PROTOCOL_MESSAGE_LENGTH + CMessageHeader::HEADER_SIZE)};
    BOOST_CHECK_EQUAL(
        quic_frame::SessionReceiveLimit(threshold, frame, window),
        threshold + frame + 4 + window);
    // A grant for a reply only the 64-bit length bounds
    // (MAX_SOLICITED_PAYLOAD_LENGTH).
    P2PReceiveBudget budget;
    budget.SetPayloadLimit(MAX - CMessageHeader::HEADER_SIZE);
    const uint64_t unbounded{quic_frame::MaxFrameLength(budget.MessageLimit())};
    BOOST_CHECK_EQUAL(unbounded, MAX);
    BOOST_CHECK_EQUAL(
        quic_frame::SessionReceiveLimit(threshold, unbounded, window), MAX);
    BOOST_CHECK_EQUAL(quic_frame::SessionReceiveLimit(MAX, 1, window), MAX);
}

// Review R7: a frame is admitted once, as its length arrives. A grant that
// ends while its body is in flight (a smaller bound in a later Feed) does
// not close the session, and the frame keeps the limit it was admitted at.
BOOST_AUTO_TEST_CASE(frame_keeps_the_limit_it_was_admitted_at) {
    const uint64_t unsolicited{MAX_PROTOCOL_MESSAGE_LENGTH +
                               CMessageHeader::HEADER_SIZE};
    const uint64_t granted{4 * unsolicited};
    const uint64_t len{quic_frame::MaxFrameLength(unsolicited) + 1};
    std::vector<uint8_t> frame(quic_frame::LENGTH_SIZE + size_t(len), 0);
    WriteLE64(frame.data(), len);
    frame[quic_frame::LENGTH_SIZE] = quic_frame::FLAG_RAW;

    P2PReceiveBudget budget;
    FrameReassembler reassembler;
    std::vector<FrameReassembler::Frame> frames;
    const Span<const uint8_t> bytes{frame};
    BOOST_REQUIRE(reassembler.Feed(bytes.first(100), frames,
                                   quic_frame::MaxFrameLength(granted),
                                   granted, &budget));
    BOOST_CHECK_EQUAL(reassembler.PendingFrameLength(), len);
    BOOST_CHECK_EQUAL(budget.LargeMessagesInTransit(), 1U);
    // The grant ended: the bound is the unsolicited one now.
    BOOST_REQUIRE(reassembler.Feed(bytes.subspan(100), frames,
                                   quic_frame::MaxFrameLength(unsolicited),
                                   unsolicited, &budget));
    BOOST_REQUIRE_EQUAL(frames.size(), 1U);
    BOOST_CHECK_EQUAL(frames[0].message_limit, granted);
    BOOST_CHECK(frames[0].large);
    BOOST_CHECK_EQUAL(reassembler.PendingFrameLength(), 0U);
    // Counted once, until the decoder hands it on.
    BOOST_CHECK_EQUAL(budget.LargeMessagesInTransit(), 1U);
    // A new frame of that length is checked against the bound now.
    FrameReassembler later;
    BOOST_CHECK(!later.Feed(bytes.first(quic_frame::LENGTH_SIZE), frames,
                            quic_frame::MaxFrameLength(unsolicited),
                            unsolicited, &budget));
    BOOST_CHECK_EQUAL(budget.LargeMessagesInTransit(), 1U);
}

// Review R5: independent frames are held to the stream window, as on
// WebSocket: the declared window before any output, and the decoder's limit.
BOOST_AUTO_TEST_CASE(independent_frame_window_is_limited) {
    StreamFramer framer;
    const std::vector<uint8_t> msg(quic_frame::INDEPENDENT_MIN + 1000, 0x5a);
    const std::vector<uint8_t> frame{framer.Encode(StreamClass::BLOCK, msg)};
    BOOST_REQUIRE_EQUAL(frame[quic_frame::LENGTH_SIZE],
                        quic_frame::FLAG_INDEPENDENT);
    std::vector<uint8_t> body(frame.begin() + quic_frame::HEADER_SIZE,
                              frame.end());
    BOOST_CHECK(P2PZstdFrameWindowWithinLimit(body));
    StreamFramer decoder;
    std::vector<uint8_t> output;
    std::string error;
    BOOST_REQUIRE(decoder.Decode(StreamClass::BLOCK,
                                 quic_frame::FLAG_INDEPENDENT, body, output,
                                 error, msg.size()));
    BOOST_CHECK(output == msg);

    // A peer's frame of 2 MiB compressed with a 2^26 window: zstd marks it
    // single-segment, so its window is its 2 MiB content, above 2^20. It
    // decodes, but is refused before any output.
    const std::vector<uint8_t> big(2 << 20, 0x5a);
    std::vector<uint8_t> wide(ZSTD_compressBound(big.size()));
    {
        ZSTD_CCtx *cctx{ZSTD_createCCtx()};
        BOOST_REQUIRE(cctx);
        BOOST_REQUIRE(!ZSTD_isError(ZSTD_CCtx_refCDict(cctx, GetP2PZstdCDict())));
        BOOST_REQUIRE(!ZSTD_isError(
            ZSTD_CCtx_setParameter(cctx, ZSTD_c_windowLog, 26)));
        const size_t n{ZSTD_compress2(cctx, wide.data(), wide.size(),
                                      big.data(), big.size())};
        ZSTD_freeCCtx(cctx);
        BOOST_REQUIRE(!ZSTD_isError(n));
        wide.resize(n);
    }
    BOOST_CHECK(!P2PZstdFrameWindowWithinLimit(wide));
    output.clear();
    BOOST_CHECK(!decoder.Decode(StreamClass::BLOCK,
                                quic_frame::FLAG_INDEPENDENT, wide, output,
                                error, big.size()));
    BOOST_CHECK(output.empty());
    // Our own frames of that size keep the stream window.
    const std::vector<uint8_t> ours{framer.Encode(StreamClass::BLOCK, big)};
    BOOST_CHECK(P2PZstdFrameWindowWithinLimit(
        Span{ours}.subspan(quic_frame::HEADER_SIZE)));
}

BOOST_AUTO_TEST_CASE(handshake_order_and_eof) {
    Peer p;
    const auto tx{Message("tx", 10)};
    const auto version{Message("version")};
    const auto verack{Message("verack")};
    p.Receive(StreamClass::TX_BODY, tx);
    BOOST_CHECK(!p.sock->HasBufferedRecv());
    p.Receive(StreamClass::CONTROL, version);
    p.Receive(StreamClass::CONTROL, verack);
    for (const auto &expected : {version, verack, tx}) {
        std::vector<uint8_t> actual(expected.size());
        BOOST_REQUIRE_EQUAL(p.sock->Recv(actual.data(), actual.size(), 0),
                            expected.size());
        BOOST_CHECK(actual == expected);
    }
    uint8_t byte;
    BOOST_CHECK_EQUAL(p.sock->Recv(&byte, 1, 0), -1);
    BOOST_CHECK_EQUAL(errno, EAGAIN);
    p.channel->MarkClosed();
    BOOST_CHECK_EQUAL(p.sock->Recv(&byte, 1, 0), 0);
}

BOOST_AUTO_TEST_CASE(coalesce_split_inventory_and_backpressure) {
    Peer p;
    auto inv{Message("inv", 1 + 2 * 36)};
    auto *payload{inv.data() + CMessageHeader::HEADER_SIZE};
    payload[0] = 2;
    WriteLE32(payload + 1, MSG_TX);
    WriteLE32(payload + 37, MSG_BLOCK);
    BOOST_REQUIRE_EQUAL(p.sock->Send(inv.data(), 7, 0), 7);
    BOOST_CHECK(p.channel->TakeTx(StreamClass::TX_ANNOUNCE).empty());
    BOOST_REQUIRE_EQUAL(p.sock->Send(inv.data() + 7, inv.size() - 7, 0),
                        inv.size() - 7);
    BOOST_CHECK_EQUAL(p.channel->TakeTx(StreamClass::TX_ANNOUNCE).size(), 1);
    BOOST_CHECK_EQUAL(p.channel->TakeTx(StreamClass::BLOCK).size(), 1);
    BOOST_CHECK_EQUAL(p.channel->Info()->splits.load(), 1);
    const auto ping{Message("ping", 8)};
    p.channel->SetEngineUnsent(StreamClass::CONTROL,
                               QuicPeerChannel::MAX_PENDING_SEND + 1);
    BOOST_CHECK_EQUAL(p.sock->Send(ping.data(), ping.size(), 0), -1);
    BOOST_CHECK_EQUAL(errno, EAGAIN);
    BOOST_CHECK(p.sock->SendBlockedByTransport());
    // Simulate the engine's drain and notification.
    p.channel->SetEngineUnsent(StreamClass::CONTROL, 0);
    p.channel->send_blocked = false;
    p.channel->Notify();
    BOOST_REQUIRE_EQUAL(p.sock->Send(ping.data(), ping.size(), 0), ping.size());
    BOOST_CHECK_EQUAL(p.channel->TakeTx(StreamClass::CONTROL).size(), 1);
}

BOOST_AUTO_TEST_CASE(reject_inconsistent_message_length) {
    Peer p;
    auto msg{Message("version")};
    WriteLE64(msg.data() + CMessageHeader::MESSAGE_SIZE_OFFSET, 100);
    p.Receive(StreamClass::CONTROL, msg);
    uint8_t byte;
    BOOST_CHECK_EQUAL(p.sock->Recv(&byte, 1, 0), -1);
    BOOST_CHECK_EQUAL(errno, ECONNRESET);
}

BOOST_AUTO_TEST_CASE(notification_after_socket_destruction) {
    Peer p;
    p.sock.reset();
    BOOST_CHECK(p.channel->SockGone());
    // A late engine notification must not terminate the process with SIGPIPE.
    p.channel->Notify();
}

BOOST_AUTO_TEST_SUITE_END()
