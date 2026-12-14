// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/server.h>

#include <addrman.h>
#include <avalanche/avalanche.h>
#include <banman.h>
#include <chainparams.h>
#include <clientversion.h>
#include <config.h>
#include <net/netsize_gossip.h>
#include <net_permissions.h>
#include <net_processing.h>
#include <net_types.h> // For banmap_t
#include <net_zstd_independent.h>
#include <net_webtransport.h>
#include <netbase.h>
#include <node/context.h>
#include <node/protocol_version.h>
#include <policy/settings.h>
#include <rpc/blockchain.h>
#include <rpc/protocol.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <sync.h>
#include <timedata.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>
#include <warnings.h>

#include <optional>

#include <univalue.h>

using node::NodeContext;
using util::Join;
using util::TrimString;

static RPCHelpMan getconnectioncount() {
    return RPCHelpMan{
        "getconnectioncount",
        "Returns the number of connections to other nodes.\n",
        {},
        RPCResult{RPCResult::Type::NUM, "", "The connection count"},
        RPCExamples{HelpExampleCli("getconnectioncount", "") +
                    HelpExampleRpc("getconnectioncount", "")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            const CConnman &connman = EnsureConnman(node);

            return connman.GetNodeCount(ConnectionDirection::Both);
        },
    };
}

static RPCHelpMan getwebtransportinfo() {
    return RPCHelpMan{
        "getwebtransportinfo",
        "Returns WebTransport endpoint, certificate and protocol information, "
        "connection counts and automatic fallback counters. H3 serves "
        "WebTransport P2P only.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ,
            "",
            "",
            {
                {RPCResult::Type::BOOL, "enabled",
                 "The WebTransport dialer is running"},
                {RPCResult::Type::BOOL, "browsercert", /*optional=*/true,
                 "Browser hash certificate mode"},
                {RPCResult::Type::STR, "h3_service", /*optional=*/true,
                 "webtransport-p2p; no generic H3 RPC service"},
                {RPCResult::Type::ARR,
                 "binds",
                 /*optional=*/true,
                 "Bound UDP listener addresses",
                 {{RPCResult::Type::STR, "", "Address and port"}}},
                {RPCResult::Type::STR, "path", /*optional=*/true,
                 "Extended CONNECT request path"},
                {RPCResult::Type::ARR,
                 "protocols",
                 /*optional=*/true,
                 "Current application protocols",
                 {{RPCResult::Type::STR, "", "Protocol token"}}},
                {RPCResult::Type::ARR,
                 "cert_sha256",
                 /*optional=*/true,
                 "Current and next full leaf DER SHA-256 hashes (hex)",
                 {{RPCResult::Type::STR, "", "Certificate hash"}}},
                {RPCResult::Type::STR, "spki", /*optional=*/true,
                 "Current certificate SPKI pin"},
                {RPCResult::Type::ARR,
                 "origins",
                 /*optional=*/true,
                 "Allowed Origins (empty accepts any)",
                 {{RPCResult::Type::STR, "", "Origin"}}},
                {RPCResult::Type::ARR,
                 "draft_codepoints",
                 /*optional=*/true,
                 "Public WebTransport standards SETTINGS identifiers",
                 {{RPCResult::Type::NUM, "", "SETTINGS identifier"}}},
                {RPCResult::Type::OBJ,
                 "connections",
                 /*optional=*/true,
                 "Private current QUIC counts (not published over HTTP)",
                 {{RPCResult::Type::NUM, "inbound", "Inbound connections"},
                  {RPCResult::Type::NUM, "outbound", "Outbound connections"},
                  {RPCResult::Type::NUM, "handshaking", "Pending handshakes"}}},
                {RPCResult::Type::NUM, "negative_cache",
                 "Unexpired automatic UDP failure entries"},
                {RPCResult::Type::OBJ,
                 "fallback",
                 "Failed automatic UDP attempts by reason",
                 {
                     {RPCResult::Type::NUM, "timeout", "Timed-out attempts"},
                     {RPCResult::Type::NUM, "refused", "Refused sessions"},
                     {RPCResult::Type::NUM, "unsupported",
                      "Peers without WebTransport support"},
                     {RPCResult::Type::NUM, "handshake", "Failed handshakes"},
                 }},
            }},
        RPCExamples{HelpExampleCli("getwebtransportinfo", "")},
        [&](const RPCHelpMan &, const Config &,
            const JSONRPCRequest &request) -> UniValue {
            auto &connman{EnsureConnman(EnsureAnyNodeContext(request.context))};
            UniValue result{GetWebTransportInfo(/*public_only=*/false)},
                fallback{UniValue::VOBJ};
            result.pushKV("negative_cache",
                          uint64_t(connman.WebTransportNegativeCacheSize()));
            const auto counts{connman.WebTransportFallbackCounts()};
            const char *names[]{"timeout", "refused", "unsupported",
                                "handshake"};
            for (size_t i{0}; i < counts.size(); ++i)
                fallback.pushKV(names[i], counts[i]);
            result.pushKV("fallback", fallback);
            return result;
        },
    };
}

static RPCHelpMan ping() {
    return RPCHelpMan{
        "ping",
        "Requests that a ping be sent to all other nodes, to measure ping "
        "time.\n"
        "Results provided in getpeerinfo, pingtime and pingwait fields are "
        "decimal seconds.\n"
        "Ping command is handled in queue with all other commands, so it "
        "measures processing backlog, not just network ping.\n",
        {},
        RPCResult{RPCResult::Type::NONE, "", ""},
        RPCExamples{HelpExampleCli("ping", "") + HelpExampleRpc("ping", "")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            PeerManager &peerman = EnsurePeerman(node);

            // Request that each node send a ping during next message processing
            // pass
            peerman.SendPings();
            return NullUniValue;
        },
    };
}

static RPCHelpMan getpeerinfo() {
    return RPCHelpMan{
        "getpeerinfo",
        "Returns data about each connected network node as a json array of "
        "objects.\n",
        {},
        RPCResult{
            RPCResult::Type::ARR,
            "",
            "",
            {{
                RPCResult::Type::OBJ,
                "",
                "",
                {{
                    {RPCResult::Type::NUM, "id", "Peer index"},
                    {RPCResult::Type::STR, "addr",
                     "(host:port) The IP address and port of the peer"},
                    {RPCResult::Type::STR, "addrbind",
                     "(ip:port) Bind address of the connection to the peer"},
                    {RPCResult::Type::STR, "addrlocal",
                     "(ip:port) Local address as reported by the peer"},
                    {RPCResult::Type::NUM, "addr_processed",
                     "The total number of addresses processed, excluding those "
                     "dropped due to rate limiting"},
                    {RPCResult::Type::NUM, "addr_rate_limited",
                     "The total number of addresses dropped due to rate "
                     "limiting"},
                    {RPCResult::Type::NUM, "last_inv_sequence",
                     "Mempool sequence number of this peer's last INV"},
                    {RPCResult::Type::NUM, "inv_to_send",
                     "How many txs we have queued to announce to this peer"},
                    {RPCResult::Type::STR, "network",
                     "Network (" +
                         Join(GetNetworkNames(/* append_unroutable */ true),
                              ", ") +
                         ")"},
                    {RPCResult::Type::NUM, "mapped_as",
                     "The AS in the BGP route to the peer used for "
                     "diversifying\n"
                     "peer selection (only available if the asmap config flag "
                     "is set)\n"},
                    {RPCResult::Type::STR_HEX, "services",
                     "The services offered"},
                    {RPCResult::Type::ARR,
                     "servicesnames",
                     "the services offered, in human-readable form",
                     {{RPCResult::Type::STR, "SERVICE_NAME",
                       "the service name if it is recognised"}}},
                    {RPCResult::Type::BOOL, "relaytxes",
                     "Whether peer has asked us to relay transactions to it"},
                    {RPCResult::Type::NUM_TIME, "lastsend",
                     "The " + UNIX_EPOCH_TIME + " of the last send"},
                    {RPCResult::Type::NUM_TIME, "lastrecv",
                     "The " + UNIX_EPOCH_TIME + " of the last receive"},
                    {RPCResult::Type::NUM_TIME, "last_msg_start",
                     "The " + UNIX_EPOCH_TIME + " of the last message start"},
                    {RPCResult::Type::NUM_TIME, "last_transaction",
                     "The " + UNIX_EPOCH_TIME +
                         " of the last valid transaction received from this "
                         "peer"},
                    {RPCResult::Type::NUM_TIME, "last_block",
                     "The " + UNIX_EPOCH_TIME +
                         " of the last block received from this peer"},
                    {RPCResult::Type::NUM, "bytessent", "The total bytes sent"},
                    {RPCResult::Type::NUM, "bytesrecv",
                     "The total bytes received"},
                    {RPCResult::Type::NUM, "bytes_inflight",
                     "The current in-flight bytes from this peer"},
                    {RPCResult::Type::NUM_TIME, "conntime",
                     "The " + UNIX_EPOCH_TIME + " of the connection"},
                    {RPCResult::Type::NUM, "timeoffset",
                     "The time offset in seconds"},
                    {RPCResult::Type::NUM, "pingtime",
                     "ping time (if available)"},
                    {RPCResult::Type::NUM, "minping",
                     "minimum observed ping time (if any at all)"},
                    {RPCResult::Type::NUM, "pingwait",
                     "ping wait (if non-zero)"},
                    {RPCResult::Type::NUM, "version",
                     "The peer version, such as 70001"},
                    {RPCResult::Type::STR, "subver", "The string version"},
                    {RPCResult::Type::BOOL, "inbound",
                     "Inbound (true) or Outbound (false)"},
                    {RPCResult::Type::BOOL, "bip152_hb_to",
                     "Whether we selected peer as (compact blocks) "
                     "high-bandwidth peer"},
                    {RPCResult::Type::BOOL, "bip152_hb_from",
                     "Whether peer selected us as (compact blocks) "
                     "high-bandwidth peer"},
                    {RPCResult::Type::STR, "connection_type",
                     "Type of connection: \n" +
                         Join(CONNECTION_TYPE_DOC, ",\n") + "."},
                    {RPCResult::Type::STR, "transport",
                     "How the P2P stream is carried: tcp, ws (WebSocket), "
                     "wss (WebSocket over TLS) or webtransport (HTTP/3 over "
                     "QUIC)"},
                    {RPCResult::Type::OBJ,
                     "webtransport",
                     /*optional=*/true,
                     "WebTransport details, for webtransport peers",
                     {
                         {RPCResult::Type::STR, "protocol",
                          "Negotiated wt-protocol (P2P framing), e.g. p2p-v1"},
                         {RPCResult::Type::STR_HEX, "draft",
                          "Newest WebTransport SETTINGS codepoint the peer "
                          "announced (2c7cf000: draft-15/16, 2b603742: "
                          "draft-02 browsers)"},
                         {RPCResult::Type::STR, "origin", /*optional=*/true,
                          "Origin of a browser peer"},
                         {RPCResult::Type::NUM, "rtt",
                          "Smoothed QUIC round-trip time (seconds)"},
                         {RPCResult::Type::NUM, "min_rtt",
                          "Minimum QUIC round-trip time (seconds)"},
                         {RPCResult::Type::NUM, "cwnd",
                          "Congestion window (bytes)"},
                         {RPCResult::Type::NUM, "lost_pkts",
                          "QUIC packets declared lost"},
                         {RPCResult::Type::NUM, "udp_bytes_sent",
                          "QUIC bytes sent, UDP payloads"},
                         {RPCResult::Type::NUM, "udp_bytes_recv",
                          "QUIC bytes received, UDP payloads"},
                         {RPCResult::Type::NUM, "splits",
                          "Messages split into one message per stream class"},
                         {RPCResult::Type::OBJ_DYN, "classes",
                          "Per stream class (control, avalanche, "
                          "tx_announce, tx_body, block)",
                          {{RPCResult::Type::OBJ,
                            "class",
                            "",
                            {
                                {RPCResult::Type::NUM, "msg_bytes_sent",
                                 "P2P message bytes sent"},
                                {RPCResult::Type::NUM, "msg_bytes_recv",
                                 "P2P message bytes received"},
                                {RPCResult::Type::NUM, "stream_bytes_sent",
                                 "Stream bytes sent (framed, compressed)"},
                                {RPCResult::Type::NUM, "stream_bytes_recv",
                                 "Stream bytes received (framed, "
                                 "compressed)"},
                            }}}},
                         {RPCResult::Type::STR_HEX, "peer_cert_fingerprint",
                          /*optional=*/true,
                          "SHA-256 of the peer's TLS certificate, if any"},
                         {RPCResult::Type::STR, "peer_spki", /*optional=*/true,
                          "base64url SHA-256 of the peer's TLS public key, "
                          "usable as a pin (wt://...#spki=)"},
                         {RPCResult::Type::STR, "alpn", /*optional=*/true,
                          "TLS ALPN protocol agreed with the peer"},
                         {RPCResult::Type::BOOL, "pinned",
                          "Whether the peer's key matched a pin (outbound) "
                          "or -p2pwebsocketpeer entry (inbound)"},
                     }},
                    {RPCResult::Type::OBJ,
                     "websocket",
                     /*optional=*/true,
                     "WebSocket transport details, for ws and wss peers",
                     {
                         {RPCResult::Type::BOOL, "tls",
                          "Whether the WebSocket runs over TLS"},
                         {RPCResult::Type::STR, "compression",
                          "none, permessage-deflate, p2p-zstd or p2p-zstd-v1 "
                          "(zstd with the prebaked P2P dictionary)"},
                         {RPCResult::Type::NUM, "independent_frames_sent",
                          "Independent (compress-once) frames sent"},
                         {RPCResult::Type::NUM, "independent_frames_recv",
                          "Independent frames received"},
                         {RPCResult::Type::NUM, "payload_bytes_sent",
                          "P2P bytes sent (before compression)"},
                         {RPCResult::Type::NUM, "payload_bytes_recv",
                          "P2P bytes received (after decompression)"},
                         {RPCResult::Type::NUM, "wire_bytes_sent",
                          "WebSocket frame bytes sent, excluding TLS"},
                         {RPCResult::Type::NUM, "wire_bytes_recv",
                          "WebSocket frame bytes received, excluding TLS"},
                         {RPCResult::Type::STR_HEX, "peer_cert_fingerprint",
                          /*optional=*/true,
                          "SHA-256 of the peer's TLS certificate, if any"},
                         {RPCResult::Type::STR, "peer_spki", /*optional=*/true,
                          "base64url SHA-256 of the peer's TLS public key, "
                          "usable as a pin (-p2pwebsocketpin, #spki=)"},
                         {RPCResult::Type::STR, "alpn", /*optional=*/true,
                          "TLS ALPN protocol agreed with the peer, if any"},
                         {RPCResult::Type::BOOL, "pinned",
                          "Whether the peer's key matched a configured pin "
                          "(outbound) or -p2pwebsocketpeer entry (inbound)"},
                     }},
                    {RPCResult::Type::NUM, "startingheight",
                     "The starting height (block) of the peer"},
                    {RPCResult::Type::NUM, "presynced_headers",
                     /*optional=*/true,
                     "The current height of header pre-synchronization with "
                     "this peer, or -1 if no low-work sync is in progress"},
                    {RPCResult::Type::NUM, "synced_headers",
                     "The last header we have in common with this peer"},
                    {RPCResult::Type::NUM, "synced_blocks",
                     "The last block we have in common with this peer"},
                    {RPCResult::Type::ARR,
                     "inflight",
                     "",
                     {
                         {RPCResult::Type::NUM, "n",
                          "The heights of blocks we're currently asking from "
                          "this peer"},
                     }},
                    {RPCResult::Type::BOOL, "addr_relay_enabled",
                     "Whether we participate in address relay with this peer"},
                    {RPCResult::Type::ARR,
                     "permissions",
                     "Any special permissions that have been granted to this "
                     "peer",
                     {
                         {RPCResult::Type::STR, "permission_type",
                          Join(NET_PERMISSIONS_DOC, ",\n") + ".\n"},
                     }},
                    {RPCResult::Type::NUM, "minfeefilter",
                     "The minimum fee rate for transactions this peer accepts"},
                    {RPCResult::Type::OBJ_DYN,
                     "bytessent_per_msg",
                     "",
                     {{RPCResult::Type::NUM, "msg",
                       "The total bytes sent aggregated by message type\n"
                       "When a message type is not listed in this json object, "
                       "the bytes sent are 0.\n"
                       "Only known message types can appear as keys in the "
                       "object."}}},
                    {RPCResult::Type::OBJ_DYN,
                     "bytesrecv_per_msg",
                     "",
                     {{RPCResult::Type::NUM, "msg",
                       "The total bytes received aggregated by message type\n"
                       "When a message type is not listed in this json object, "
                       "the bytes received are 0.\n"
                       "Only known message types can appear as keys in the "
                       "object and all bytes received\n"
                       "of unknown message types are listed under '" +
                           NET_MESSAGE_TYPE_OTHER + "'."}}},
                }},
            }},
        },
        RPCExamples{HelpExampleCli("getpeerinfo", "") +
                    HelpExampleRpc("getpeerinfo", "")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            const CConnman &connman = EnsureConnman(node);
            const PeerManager &peerman = EnsurePeerman(node);

            std::vector<CNodeStats> vstats;
            connman.GetNodeStats(vstats);

            UniValue ret(UniValue::VARR);

            for (const CNodeStats &stats : vstats) {
                UniValue obj(UniValue::VOBJ);
                CNodeStateStats statestats;
                bool fStateStats =
                    peerman.GetNodeStateStats(stats.nodeid, statestats);
                obj.pushKV("id", stats.nodeid);
                obj.pushKV("addr", stats.m_addr_name);
                if (stats.addrBind.IsValid()) {
                    obj.pushKV("addrbind", stats.addrBind.ToStringAddrPort());
                }
                if (!(stats.addrLocal.empty())) {
                    obj.pushKV("addrlocal", stats.addrLocal);
                }
                obj.pushKV("network", GetNetworkName(stats.m_network));
                if (stats.m_mapped_as != 0) {
                    obj.pushKV("mapped_as", uint64_t(stats.m_mapped_as));
                }
                ServiceFlags services{fStateStats ? statestats.their_services
                                                  : ServiceFlags::NODE_NONE};
                obj.pushKV("services", strprintf("%016x", services));
                obj.pushKV("servicesnames", GetServicesNames(services));
                obj.pushKV("lastsend", TicksSinceEpoch<std::chrono::seconds>(
                                           stats.m_last_send));
                obj.pushKV("lastrecv", TicksSinceEpoch<std::chrono::seconds>(
                                           stats.m_last_recv));
                obj.pushKV("last_msg_start",
                           TicksSinceEpoch<std::chrono::seconds>(
                               stats.m_last_msg_start));
                obj.pushKV("last_transaction",
                           count_seconds(stats.m_last_tx_time));
                if (node.avalanche) {
                    obj.pushKV("last_proof",
                               count_seconds(stats.m_last_proof_time));
                }
                obj.pushKV("last_block",
                           count_seconds(stats.m_last_block_time));
                obj.pushKV("bytessent", stats.nSendBytes);
                obj.pushKV("bytesrecv", stats.nRecvBytes);
                obj.pushKV("bytes_inflight", stats.nInflightBytes);
                obj.pushKV("conntime", TicksSinceEpoch<std::chrono::seconds>(
                                           stats.m_connected));
                obj.pushKV("timeoffset", stats.nTimeOffset);
                if (stats.m_last_ping_time > 0us) {
                    obj.pushKV("pingtime",
                               CountSecondsDouble(stats.m_last_ping_time));
                }
                if (stats.m_min_ping_time <
                    decltype(CNode::m_min_ping_time.load())::max()) {
                    obj.pushKV("minping",
                               CountSecondsDouble(stats.m_min_ping_time));
                }
                if (fStateStats && statestats.m_ping_wait > 0s) {
                    obj.pushKV("pingwait",
                               CountSecondsDouble(statestats.m_ping_wait));
                }
                obj.pushKV("version", stats.nVersion);
                // Use the sanitized form of subver here, to avoid tricksy
                // remote peers from corrupting or modifying the JSON output by
                // putting special characters in their ver message.
                obj.pushKV("subver", stats.cleanSubVer);
                obj.pushKV("inbound", stats.fInbound);
                obj.pushKV("bip152_hb_to", stats.m_bip152_highbandwidth_to);
                obj.pushKV("bip152_hb_from", stats.m_bip152_highbandwidth_from);
                if (fStateStats) {
                    obj.pushKV("startingheight", statestats.m_starting_height);
                    obj.pushKV("presynced_headers", statestats.presync_height);
                    obj.pushKV("synced_headers", statestats.nSyncHeight);
                    obj.pushKV("synced_blocks", statestats.nCommonHeight);
                    UniValue heights(UniValue::VARR);
                    for (const int height : statestats.vHeightInFlight) {
                        heights.push_back(height);
                    }
                    obj.pushKV("inflight", std::move(heights));
                    obj.pushKV("relaytxes", statestats.m_relay_txs);
                    obj.pushKV("minfeefilter",
                               statestats.m_fee_filter_received);
                    obj.pushKV("addr_relay_enabled",
                               statestats.m_addr_relay_enabled);
                    obj.pushKV("addr_processed", statestats.m_addr_processed);
                    obj.pushKV("addr_rate_limited",
                               statestats.m_addr_rate_limited);
                    obj.pushKV("last_inv_sequence", statestats.m_last_inv_seq);
                    obj.pushKV("inv_to_send", statestats.m_inv_to_send);
                }
                UniValue permissions(UniValue::VARR);
                for (const auto &permission :
                     NetPermissions::ToStrings(stats.m_permission_flags)) {
                    permissions.push_back(permission);
                }
                obj.pushKV("permissions", std::move(permissions));

                UniValue sendPerMsgType(UniValue::VOBJ);
                for (const auto &i : stats.mapSendBytesPerMsgType) {
                    if (i.second > 0) {
                        sendPerMsgType.pushKV(i.first, i.second);
                    }
                }
                obj.pushKV("bytessent_per_msg", std::move(sendPerMsgType));

                UniValue recvPerMsgType(UniValue::VOBJ);
                for (const auto &i : stats.mapRecvBytesPerMsgType) {
                    if (i.second > 0) {
                        recvPerMsgType.pushKV(i.first, i.second);
                    }
                }
                obj.pushKV("bytesrecv_per_msg", std::move(recvPerMsgType));
                obj.pushKV("connection_type",
                           ConnectionTypeAsString(stats.m_conn_type));
                if (const auto &ws = stats.m_websocket_info) {
                    obj.pushKV("transport", ws->tls ? "wss" : "ws");
                    UniValue wsobj(UniValue::VOBJ);
                    wsobj.pushKV("tls", ws->tls);
                    wsobj.pushKV("compression",
                                 P2PWebSocketCompressionName(ws->compression));
                    wsobj.pushKV("independent_frames_sent",
                                 ws->independent_frames_sent.load());
                    wsobj.pushKV("independent_frames_recv",
                                 ws->independent_frames_recv.load());
                    wsobj.pushKV("payload_bytes_sent",
                                 ws->payload_bytes_sent.load());
                    wsobj.pushKV("payload_bytes_recv",
                                 ws->payload_bytes_recv.load());
                    wsobj.pushKV("wire_bytes_sent", ws->wire_bytes_sent.load());
                    wsobj.pushKV("wire_bytes_recv", ws->wire_bytes_recv.load());
                    if (!ws->peer_cert_fingerprint_hex.empty()) {
                        wsobj.pushKV("peer_cert_fingerprint",
                                     ws->peer_cert_fingerprint_hex);
                    }
                    if (!ws->alpn.empty()) {
                        wsobj.pushKV("alpn", ws->alpn);
                    }
                    if (!ws->peer_spki.empty()) {
                        wsobj.pushKV("peer_spki", ws->peer_spki);
                    }
                    wsobj.pushKV("pinned", ws->pinned);
                    obj.pushKV("websocket", std::move(wsobj));
                } else if (const auto &wt = stats.m_quic_info) {
                    obj.pushKV("transport", "webtransport");
                    UniValue wtobj(UniValue::VOBJ);
                    wtobj.pushKV("protocol", wt->protocol);
                    wtobj.pushKV("draft", strprintf("%x", wt->draft));
                    if (!wt->origin.empty()) {
                        wtobj.pushKV("origin", wt->origin);
                    }
                    wtobj.pushKV("rtt", wt->rtt_us.load() / 1e6);
                    wtobj.pushKV("min_rtt", wt->min_rtt_us.load() / 1e6);
                    wtobj.pushKV("cwnd", wt->cwnd.load());
                    wtobj.pushKV("lost_pkts", wt->lost_pkts.load());
                    wtobj.pushKV("udp_bytes_sent", wt->udp_bytes_sent.load());
                    wtobj.pushKV("udp_bytes_recv", wt->udp_bytes_recv.load());
                    wtobj.pushKV("splits", wt->splits.load());
                    UniValue classes(UniValue::VOBJ);
                    for (const StreamClass c : ALL_STREAM_CLASSES) {
                        const size_t i{StreamClassIndex(c)};
                        UniValue cls(UniValue::VOBJ);
                        cls.pushKV("msg_bytes_sent", wt->msg_bytes_sent[i].load());
                        cls.pushKV("msg_bytes_recv", wt->msg_bytes_recv[i].load());
                        cls.pushKV("stream_bytes_sent",
                                   wt->stream_bytes_sent[i].load());
                        cls.pushKV("stream_bytes_recv",
                                   wt->stream_bytes_recv[i].load());
                        classes.pushKV(StreamClassName(c), std::move(cls));
                    }
                    wtobj.pushKV("classes", std::move(classes));
                    if (!wt->peer_cert_fingerprint_hex.empty()) {
                        wtobj.pushKV("peer_cert_fingerprint",
                                     wt->peer_cert_fingerprint_hex);
                    }
                    if (!wt->peer_spki.empty()) {
                        wtobj.pushKV("peer_spki", wt->peer_spki);
                    }
                    if (!wt->alpn.empty()) {
                        wtobj.pushKV("alpn", wt->alpn);
                    }
                    wtobj.pushKV("pinned", wt->pinned);
                    obj.pushKV("webtransport", std::move(wtobj));
                } else {
                    obj.pushKV("transport", "tcp");
                }

                ret.push_back(std::move(obj));
            }

            return ret;
        },
    };
}

static RPCHelpMan addnode() {
    return RPCHelpMan{
        "addnode",
        "Attempts to add or remove a node from the addnode list.\n"
        "Or try a connection to a node once.\n"
        "Nodes added using addnode (or -connect) are protected from "
        "DoS disconnection and are not required to be\n"
        "full nodes as other outbound peers are (though such peers "
        "will not be synced from).\n",
        {
            {"node", RPCArg::Type::STR, RPCArg::Optional::NO,
             "The address of the peer to connect to"},
            {"command", RPCArg::Type::STR, RPCArg::Optional::NO,
             "'add' to add a node to the list, 'remove' to remove a "
             "node from the list, 'onetry' to try a connection to the "
             "node once"},
        },
        RPCResult{RPCResult::Type::NONE, "", ""},
        RPCExamples{
            HelpExampleCli("addnode", "\"192.168.0.6:8333\" \"onetry\"") +
            HelpExampleRpc("addnode", "\"192.168.0.6:8333\", \"onetry\"")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            const auto command{self.Arg<std::string>("command")};
            if (command != "onetry" && command != "add" &&
                command != "remove") {
                throw std::runtime_error(self.ToString());
            }

            NodeContext &node = EnsureAnyNodeContext(request.context);
            CConnman &connman = EnsureConnman(node);

            const auto node_arg{self.Arg<std::string>("node")};
            // TODO: apply core#29277 when backporting the "v2transport" arg

            if (command == "onetry") {
                CAddress addr;
                connman.OpenNetworkConnection(
                    addr, /*fCountFailure=*/false, /*grantOutbound=*/nullptr,
                    node_arg.c_str(), ConnectionType::MANUAL);
                return NullUniValue;
            }

            if ((command == "add") && (!connman.AddNode(node_arg))) {
                throw JSONRPCError(RPC_CLIENT_NODE_ALREADY_ADDED,
                                   "Error: Node already added");
            } else if ((command == "remove") &&
                       (!connman.RemoveAddedNode(node_arg))) {
                throw JSONRPCError(
                    RPC_CLIENT_NODE_NOT_ADDED,
                    "Error: Node could not be removed. It has not been "
                    "added previously.");
            }

            return NullUniValue;
        },
    };
}

static RPCHelpMan addconnection() {
    return RPCHelpMan{
        "addconnection",
        "\nOpen an outbound connection to a specified node. This RPC is for "
        "testing only.\n",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO,
             "The IP address and port to attempt connecting to."},
            {"connection_type", RPCArg::Type::STR, RPCArg::Optional::NO,
             "Type of connection to open (\"outbound-full-relay\", "
             "\"block-relay-only\", \"addr-fetch\", \"feeler\" or "
             "\"avalanche\")."},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR, "address",
                       "Address of newly added connection."},
                      {RPCResult::Type::STR, "connection_type",
                       "Type of connection opened."},
                  }},
        RPCExamples{
            HelpExampleCli("addconnection",
                           "\"192.168.0.6:8333\" \"outbound-full-relay\"") +
            HelpExampleRpc("addconnection",
                           "\"192.168.0.6:8333\" \"outbound-full-relay\"")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            if (config.GetChainParams().GetChainType() != ChainType::REGTEST) {
                throw std::runtime_error("addconnection is for regression "
                                         "testing (-regtest mode) only.");
            }

            NodeContext &node = EnsureAnyNodeContext(request.context);

            const std::string address = request.params[0].get_str();
            const std::string conn_type_in{
                TrimString(request.params[1].get_str())};
            ConnectionType conn_type{};
            if (conn_type_in == "outbound-full-relay") {
                conn_type = ConnectionType::OUTBOUND_FULL_RELAY;
            } else if (conn_type_in == "block-relay-only") {
                conn_type = ConnectionType::BLOCK_RELAY;
            } else if (conn_type_in == "addr-fetch") {
                conn_type = ConnectionType::ADDR_FETCH;
            } else if (conn_type_in == "feeler") {
                conn_type = ConnectionType::FEELER;
            } else if (conn_type_in == "avalanche") {
                if (!node.avalanche) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER,
                                       "Error: avalanche outbound requested "
                                       "but avalanche is not enabled.");
                }
                conn_type = ConnectionType::AVALANCHE_OUTBOUND;
            } else {
                throw JSONRPCError(RPC_INVALID_PARAMETER, self.ToString());
            }

            CConnman &connman = EnsureConnman(node);

            const bool success = connman.AddConnection(address, conn_type);
            if (!success) {
                throw JSONRPCError(RPC_CLIENT_NODE_CAPACITY_REACHED,
                                   "Error: Already at capacity for specified "
                                   "connection type.");
            }

            UniValue info(UniValue::VOBJ);
            info.pushKV("address", address);
            info.pushKV("connection_type", conn_type_in);

            return info;
        },
    };
}

static RPCHelpMan disconnectnode() {
    return RPCHelpMan{
        "disconnectnode",
        "Immediately disconnects from the specified peer node.\n"
        "\nStrictly one out of 'address' and 'nodeid' can be provided to "
        "identify the node.\n"
        "\nTo disconnect by nodeid, either set 'address' to the empty string, "
        "or call using the named 'nodeid' argument only.\n",
        {
            {"address", RPCArg::Type::STR,
             RPCArg::DefaultHint{"fallback to nodeid"},
             "The IP address/port of the node"},
            {"nodeid", RPCArg::Type::NUM,
             RPCArg::DefaultHint{"fallback to address"},
             "The node ID (see getpeerinfo for node IDs)"},
        },
        RPCResult{RPCResult::Type::NONE, "", ""},
        RPCExamples{HelpExampleCli("disconnectnode", "\"192.168.0.6:8333\"") +
                    HelpExampleCli("disconnectnode", "\"\" 1") +
                    HelpExampleRpc("disconnectnode", "\"192.168.0.6:8333\"") +
                    HelpExampleRpc("disconnectnode", "\"\", 1")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            CConnman &connman = EnsureConnman(node);

            bool success;
            const UniValue &address_arg = request.params[0];
            const UniValue &id_arg = request.params[1];

            if (!address_arg.isNull() && id_arg.isNull()) {
                /* handle disconnect-by-address */
                success = connman.DisconnectNode(address_arg.get_str());
            } else if (!id_arg.isNull() && (address_arg.isNull() ||
                                            (address_arg.isStr() &&
                                             address_arg.get_str().empty()))) {
                /* handle disconnect-by-id */
                NodeId nodeid = (NodeId)id_arg.getInt<int64_t>();
                success = connman.DisconnectNode(nodeid);
            } else {
                throw JSONRPCError(
                    RPC_INVALID_PARAMS,
                    "Only one of address and nodeid should be provided.");
            }

            if (!success) {
                throw JSONRPCError(RPC_CLIENT_NODE_NOT_CONNECTED,
                                   "Node not found in connected nodes");
            }

            return NullUniValue;
        },
    };
}

static RPCHelpMan getaddednodeinfo() {
    return RPCHelpMan{
        "getaddednodeinfo",
        "Returns information about the given added node, or all added nodes\n"
        "(note that onetry addnodes are not listed here)\n",
        {
            {"node", RPCArg::Type::STR, RPCArg::DefaultHint{"all nodes"},
             "If provided, return information about this specific node, "
             "otherwise all nodes are returned."},
        },
        RPCResult{
            RPCResult::Type::ARR,
            "",
            "",
            {
                {RPCResult::Type::OBJ,
                 "",
                 "",
                 {
                     {RPCResult::Type::STR, "addednode",
                      "The node IP address or name (as provided to addnode)"},
                     {RPCResult::Type::BOOL, "connected", "If connected"},
                     {RPCResult::Type::ARR,
                      "addresses",
                      "Only when connected = true",
                      {
                          {RPCResult::Type::OBJ,
                           "",
                           "",
                           {
                               {RPCResult::Type::STR, "address",
                                "The bitcoin server IP and port we're "
                                "connected to"},
                               {RPCResult::Type::STR, "connected",
                                "connection, inbound or outbound"},
                           }},
                      }},
                 }},
            }},
        RPCExamples{HelpExampleCli("getaddednodeinfo", "\"192.168.0.201\"") +
                    HelpExampleRpc("getaddednodeinfo", "\"192.168.0.201\"")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            const CConnman &connman = EnsureConnman(node);

            std::vector<AddedNodeInfo> vInfo = connman.GetAddedNodeInfo();

            if (!request.params[0].isNull()) {
                bool found = false;
                for (const AddedNodeInfo &info : vInfo) {
                    if (info.strAddedNode == request.params[0].get_str()) {
                        vInfo.assign(1, info);
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    throw JSONRPCError(RPC_CLIENT_NODE_NOT_ADDED,
                                       "Error: Node has not been added.");
                }
            }

            UniValue ret(UniValue::VARR);

            for (const AddedNodeInfo &info : vInfo) {
                UniValue obj(UniValue::VOBJ);
                obj.pushKV("addednode", info.strAddedNode);
                obj.pushKV("connected", info.fConnected);
                UniValue addresses(UniValue::VARR);
                if (info.fConnected) {
                    UniValue address(UniValue::VOBJ);
                    address.pushKV("address",
                                   info.resolvedAddress.ToStringAddrPort());
                    address.pushKV("connected",
                                   info.fInbound ? "inbound" : "outbound");
                    addresses.push_back(std::move(address));
                }
                obj.pushKV("addresses", std::move(addresses));
                ret.push_back(std::move(obj));
            }

            return ret;
        },
    };
}

static RPCHelpMan getnettotals() {
    return RPCHelpMan{
        "getnettotals",
        "Returns information about network traffic, including bytes in, "
        "bytes out,\n"
        "and current time.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ,
            "",
            "",
            {
                {RPCResult::Type::NUM, "totalbytesrecv",
                 "Total bytes received"},
                {RPCResult::Type::NUM, "totalbytessent", "Total bytes sent"},
                {RPCResult::Type::NUM_TIME, "timemillis",
                 "Current " + UNIX_EPOCH_TIME + " in milliseconds"},
                {RPCResult::Type::OBJ,
                 "uploadtarget",
                 "",
                 {
                     {RPCResult::Type::NUM, "timeframe",
                      "Length of the measuring timeframe in seconds"},
                     {RPCResult::Type::NUM, "target", "Target in bytes"},
                     {RPCResult::Type::BOOL, "target_reached",
                      "True if target is reached"},
                     {RPCResult::Type::BOOL, "serve_historical_blocks",
                      "True if serving historical blocks"},
                     {RPCResult::Type::NUM, "bytes_left_in_cycle",
                      "Bytes left in current time cycle"},
                     {RPCResult::Type::NUM, "time_left_in_cycle",
                      "Seconds left in current time cycle"},
                 }},
                {RPCResult::Type::OBJ,
                 "websocket",
                 "Totals over P2P WebSocket peers (also counted above as "
                 "uncompressed P2P bytes)",
                 {
                     {RPCResult::Type::NUM, "payload_bytes_sent",
                      "P2P bytes sent (before compression)"},
                     {RPCResult::Type::NUM, "payload_bytes_recv",
                      "P2P bytes received (after decompression)"},
                     {RPCResult::Type::NUM, "wire_bytes_sent",
                      "WebSocket frame bytes sent, excluding TLS"},
                     {RPCResult::Type::NUM, "wire_bytes_recv",
                      "WebSocket frame bytes received, excluding TLS"},
                 }},
            }},
        RPCExamples{HelpExampleCli("getnettotals", "") +
                    HelpExampleRpc("getnettotals", "")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            const CConnman &connman = EnsureConnman(node);

            UniValue obj(UniValue::VOBJ);
            obj.pushKV("totalbytesrecv", connman.GetTotalBytesRecv());
            obj.pushKV("totalbytessent", connman.GetTotalBytesSent());
            obj.pushKV("timemillis", GetTimeMillis());

            UniValue outboundLimit(UniValue::VOBJ);
            outboundLimit.pushKV(
                "timeframe", count_seconds(connman.GetMaxOutboundTimeframe()));
            outboundLimit.pushKV("target", connman.GetMaxOutboundTarget());
            outboundLimit.pushKV("target_reached",
                                 connman.OutboundTargetReached(false));
            outboundLimit.pushKV("serve_historical_blocks",
                                 !connman.OutboundTargetReached(true));
            outboundLimit.pushKV("bytes_left_in_cycle",
                                 connman.GetOutboundTargetBytesLeft());
            outboundLimit.pushKV(
                "time_left_in_cycle",
                count_seconds(connman.GetMaxOutboundTimeLeftInCycle()));
            obj.pushKV("uploadtarget", std::move(outboundLimit));

            const auto &ws_totals{GetWebSocketTransportTotals()};
            UniValue websocket(UniValue::VOBJ);
            websocket.pushKV("payload_bytes_sent",
                             ws_totals.payload_bytes_sent.load());
            websocket.pushKV("payload_bytes_recv",
                             ws_totals.payload_bytes_recv.load());
            websocket.pushKV("wire_bytes_sent",
                             ws_totals.wire_bytes_sent.load());
            websocket.pushKV("wire_bytes_recv",
                             ws_totals.wire_bytes_recv.load());
            obj.pushKV("websocket", std::move(websocket));
            return obj;
        },
    };
}

static UniValue GetNetworksInfo() {
    UniValue networks(UniValue::VARR);
    for (int n = 0; n < NET_MAX; ++n) {
        enum Network network = static_cast<enum Network>(n);
        if (network == NET_UNROUTABLE || network == NET_CJDNS ||
            network == NET_INTERNAL || network == NET_WSS) {
            continue;
        }
        Proxy proxy;
        UniValue obj(UniValue::VOBJ);
        GetProxy(network, proxy);
        obj.pushKV("name", GetNetworkName(network));
        obj.pushKV("limited", !IsReachable(network));
        obj.pushKV("reachable", IsReachable(network));
        obj.pushKV("proxy", proxy.IsValid() ? proxy.ToString() : std::string());
        obj.pushKV("proxy_randomize_credentials",
                   proxy.m_randomize_credentials);
        networks.push_back(std::move(obj));
    }
    return networks;
}

static RPCHelpMan getnetworkinfo() {
    const auto ticker = Currency::getTicker();
    return RPCHelpMan{
        "getnetworkinfo",
        "Returns an object containing various state info regarding P2P "
        "networking.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ,
            "",
            "",
            {
                {RPCResult::Type::OBJ,
                 "p2p_compress_once",
                 "Independent p2p-lotus compression/cache counters",
                 {
                     {RPCResult::Type::NUM, "threshold_bytes",
                      "Outgoing threshold (0 disables)"},
                     {RPCResult::Type::NUM, "dictionary_version",
                      "Dictionary version"},
                     {RPCResult::Type::NUM, "hits", "Block cache hits"},
                     {RPCResult::Type::NUM, "misses", "Block cache misses"},
                     {RPCResult::Type::NUM, "compressions",
                      "Block compression operations"},
                     {RPCResult::Type::NUM, "evictions", "Cache evictions"},
                     {RPCResult::Type::NUM, "bytes",
                      "Retained compressed buffer allocation bytes"},
                     {RPCResult::Type::NUM, "entries", "Retained blocks"},
                 }},
                {RPCResult::Type::NUM, "version", "the server version"},
                {RPCResult::Type::STR, "subversion",
                 "the server subversion string"},
                {RPCResult::Type::NUM, "protocolversion",
                 "the protocol version"},
                {RPCResult::Type::STR_HEX, "localservices",
                 "the services we offer to the network"},
                {RPCResult::Type::ARR,
                 "localservicesnames",
                 "the services we offer to the network, in human-readable form",
                 {
                     {RPCResult::Type::STR, "SERVICE_NAME", "the service name"},
                 }},
                {RPCResult::Type::BOOL, "localrelay",
                 "true if transaction relay is requested from peers"},
                {RPCResult::Type::NUM, "timeoffset", "the time offset"},
                {RPCResult::Type::NUM, "connections",
                 "the total number of connections"},
                {RPCResult::Type::NUM, "connections_in",
                 "the number of inbound connections"},
                {RPCResult::Type::NUM, "connections_out",
                 "the number of outbound connections"},
                {RPCResult::Type::BOOL, "networkactive",
                 "whether p2p networking is enabled"},
                {RPCResult::Type::ARR,
                 "networks",
                 "information per network",
                 {
                     {RPCResult::Type::OBJ,
                      "",
                      "",
                      {
                          {RPCResult::Type::STR, "name",
                           "network (" + Join(GetNetworkNames(), ", ") + ")"},
                          {RPCResult::Type::BOOL, "limited",
                           "is the network limited using -onlynet?"},
                          {RPCResult::Type::BOOL, "reachable",
                           "is the network reachable?"},
                          {RPCResult::Type::STR, "proxy",
                           "(\"host:port\") the proxy that is used for this "
                           "network, or empty if none"},
                          {RPCResult::Type::BOOL, "proxy_randomize_credentials",
                           "Whether randomized credentials are used"},
                      }},
                 }},
                {RPCResult::Type::ARR,
                 "localaddresses",
                 "list of local addresses",
                 {
                     {RPCResult::Type::OBJ,
                      "",
                      "",
                      {
                          {RPCResult::Type::STR, "address", "network address"},
                          {RPCResult::Type::NUM, "port", "network port"},
                          {RPCResult::Type::NUM, "score", "relative score"},
                      }},
                 }},
                {RPCResult::Type::NUM, "estimated_network_size",
                 "Estimated number of nodes that speak the netsize message, "
                 "from the median of the smallest ids of the settled recent "
                 "blocks this node saw arrive at the tip; null with fewer "
                 "than 16 of those. Informational only: "
                 "keys are free, so a peer can try many and inflate it, "
                 "and peers that withhold their ids make it smaller. "
                 "Nothing in the node acts on it.",
                 {},
                 /*skip_type_check=*/true},
                {RPCResult::Type::NUM, "estimated_network_size_blocks",
                 "Settled blocks with a smallest id behind the estimate"},
                {RPCResult::Type::STR, "warnings",
                 "any network and blockchain warnings"},
            }},
        RPCExamples{HelpExampleCli("getnetworkinfo", "") +
                    HelpExampleRpc("getnetworkinfo", "")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            LOCK(cs_main);
            UniValue obj(UniValue::VOBJ);
            const auto compression = GetP2PIndependentFrameCache().GetStats();
            UniValue cache(UniValue::VOBJ);
            cache.pushKV("threshold_bytes",
                         uint64_t(g_p2p_compress_once_threshold.load()));
            cache.pushKV("dictionary_version", uint64_t(P2P_ZSTD_DICT_VERSION));
            cache.pushKV("hits", compression.hits);
            cache.pushKV("misses", compression.misses);
            cache.pushKV("compressions", compression.compressions);
            cache.pushKV("evictions", compression.evictions);
            cache.pushKV("bytes", uint64_t(compression.bytes));
            cache.pushKV("entries", uint64_t(compression.entries));
            obj.pushKV("p2p_compress_once", cache);
            obj.pushKV("version", CLIENT_VERSION);
            obj.pushKV("subversion", userAgent(config));
            obj.pushKV("protocolversion", PROTOCOL_VERSION);
            NodeContext &node = EnsureAnyNodeContext(request.context);
            if (node.connman) {
                ServiceFlags services = node.connman->GetLocalServices();
                obj.pushKV("localservices", strprintf("%016x", services));
                obj.pushKV("localservicesnames", GetServicesNames(services));
            }
            if (node.peerman) {
                obj.pushKV("localrelay", !node.peerman->IgnoresIncomingTxs());
            }
            obj.pushKV("timeoffset", GetTimeOffset());
            if (node.connman) {
                obj.pushKV("networkactive", node.connman->GetNetworkActive());
                obj.pushKV("connections", node.connman->GetNodeCount(
                                              ConnectionDirection::Both));
                obj.pushKV("connections_in",
                           node.connman->GetNodeCount(ConnectionDirection::In));
                obj.pushKV("connections_out", node.connman->GetNodeCount(
                                                  ConnectionDirection::Out));
            }
            obj.pushKV("networks", GetNetworksInfo());
            UniValue localAddresses(UniValue::VARR);
            {
                LOCK(g_maplocalhost_mutex);
                for (const std::pair<const CNetAddr, LocalServiceInfo> &item :
                     mapLocalHost) {
                    UniValue rec(UniValue::VOBJ);
                    rec.pushKV("address", item.first.ToStringAddr());
                    rec.pushKV("port", item.second.nPort);
                    rec.pushKV("score", item.second.nScore);
                    localAddresses.push_back(std::move(rec));
                }
            }
            obj.pushKV("localaddresses", std::move(localAddresses));
            const netsize::Estimate estimate{
                node.netsize ? node.netsize->GetEstimate()
                             : netsize::Estimate{}};
            obj.pushKV("estimated_network_size",
                       estimate.size ? UniValue{*estimate.size} : UniValue{});
            obj.pushKV("estimated_network_size_blocks",
                       uint64_t(estimate.blocks));
            obj.pushKV("warnings", GetWarnings(false).original);
            return obj;
        },
    };
}

static RPCHelpMan getnetworksizeinfo() {
    return RPCHelpMan{
        "getnetworksizeinfo",
        "\nThe network-size window, for tests: the node's public key, the "
        "smallest id of each block, and the claims sent and received.\n",
        {},
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR_HEX, "pubkey", "This node's key"},
                      {RPCResult::Type::NUM, "sent", "Claims sent"},
                      {RPCResult::Type::NUM, "received", "Claims received from peers that advertise the service (from any other a claim is ignored)"},
                      {RPCResult::Type::NUM, "unverified",
                       "Received claims dropped before the proof check (they "
                       "name a block outside the window, or improve nothing "
                       "and their sender has delivered a checked claim)"},
                      {RPCResult::Type::NUM, "verified",
                       "Received claims whose proof was checked and good"},
                      {RPCResult::Type::NUM, "bad_proof",
                       "Received claims with a bad proof (the sender is "
                       "punished)"},
                      {RPCResult::Type::NUM, "minimum_changes",
                       "Times a block's smallest id changed (own claims "
                       "included)"},
                      {RPCResult::Type::NUM, "verify_ns",
                       "Wall time spent checking proofs, in nanoseconds"},
                      {RPCResult::Type::NUM, "peers_inbound",
                       "Inbound peers that speak the message"},
                      {RPCResult::Type::NUM, "peers_outbound",
                       "Outbound peers that speak the message"},
                      {RPCResult::Type::NUM, "sources",
                       "Connected peers that have delivered a claim whose "
                       "proof checked"},
                      {RPCResult::Type::ARR,
                       "blocks",
                       "The window, newest first",
                       {
                           {RPCResult::Type::OBJ,
                            "",
                            "",
                            {
                                {RPCResult::Type::STR_HEX, "hash",
                                 "Block hash"},
                                {RPCResult::Type::NUM, "height",
                                 "Block height"},
                                {RPCResult::Type::STR_HEX, "min_id",
                                 /*optional=*/true,
                                 "Smallest id seen, as a 256-bit number"},
                                {RPCResult::Type::BOOL, "own",
                                 "The smallest id is this node's"},
                                {RPCResult::Type::BOOL, "seen_at_tip",
                                 "This node saw it arrive as its new tip, "
                                 "at the front, with a peer that had sent a "
                                 "valid claim: it counts in the estimate"},
                            }},
                       }},
                  }},
        RPCExamples{HelpExampleCli("getnetworksizeinfo", "")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            if (!node.netsize) {
                throw JSONRPCError(RPC_CLIENT_P2P_DISABLED,
                                   "Error: network size is not running");
            }
            const netsize::Gossip &gossip{*node.netsize};
            UniValue obj(UniValue::VOBJ);
            obj.pushKV("pubkey", HexStr(gossip.PubKey()));
            obj.pushKV("sent", gossip.m_sent.load());
            obj.pushKV("received", gossip.m_received.load());
            obj.pushKV("unverified", gossip.m_unverified.load());
            obj.pushKV("verified", gossip.m_verified.load());
            obj.pushKV("bad_proof", gossip.m_bad_proof.load());
            obj.pushKV("minimum_changes", gossip.m_minimum_changes.load());
            obj.pushKV("verify_ns", gossip.m_verify_ns.load());
            obj.pushKV("peers_inbound", gossip.m_peers_inbound.load());
            obj.pushKV("peers_outbound", gossip.m_peers_outbound.load());
            obj.pushKV("sources", uint64_t(gossip.Sources()));
            UniValue blocks(UniValue::VARR);
            for (const auto &m : gossip.GetMinima()) {
                UniValue b(UniValue::VOBJ);
                b.pushKV("hash", m.block.GetHex());
                b.pushKV("height", m.height);
                if (m.min_id) {
                    b.pushKV("min_id", m.min_id->GetHex());
                }
                b.pushKV("own", m.own);
                b.pushKV("seen_at_tip", m.seen_at_tip);
                blocks.push_back(std::move(b));
            }
            obj.pushKV("blocks", std::move(blocks));
            return obj;
        },
    };
}

static RPCHelpMan setban() {
    return RPCHelpMan{
        "setban",
        "Attempts to add or remove an IP/Subnet from the banned list.\n",
        {
            {"subnet", RPCArg::Type::STR, RPCArg::Optional::NO,
             "The IP/Subnet (see getpeerinfo for nodes IP) with an optional "
             "netmask (default is /32 = single IP)"},
            {"command", RPCArg::Type::STR, RPCArg::Optional::NO,
             "'add' to add an IP/Subnet to the list, 'remove' to remove an "
             "IP/Subnet from the list"},
            {"bantime", RPCArg::Type::NUM, RPCArg::Default{0},
             "time in seconds how long (or until when if [absolute] is set) "
             "the IP is banned (0 or empty means using the default time of 24h "
             "which can also be overwritten by the -bantime startup argument)"},
            {"absolute", RPCArg::Type::BOOL, RPCArg::Default{false},
             "If set, the bantime must be an absolute timestamp expressed in " +
                 UNIX_EPOCH_TIME},
        },
        RPCResult{RPCResult::Type::NONE, "", ""},
        RPCExamples{
            HelpExampleCli("setban", "\"192.168.0.6\" \"add\" 86400") +
            HelpExampleCli("setban", "\"192.168.0.0/24\" \"add\"") +
            HelpExampleRpc("setban", "\"192.168.0.6\", \"add\", 86400")},
        [&](const RPCHelpMan &help, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            std::string strCommand;
            if (!request.params[1].isNull()) {
                strCommand = request.params[1].get_str();
            }

            if (strCommand != "add" && strCommand != "remove") {
                throw std::runtime_error(help.ToString());
            }

            NodeContext &node = EnsureAnyNodeContext(request.context);
            if (!node.banman) {
                throw JSONRPCError(RPC_DATABASE_ERROR,
                                   "Error: Ban database not loaded");
            }

            CSubNet subNet;
            CNetAddr netAddr;
            bool isSubnet = false;

            if (request.params[0].get_str().find('/') != std::string::npos) {
                isSubnet = true;
            }

            if (!isSubnet) {
                const std::optional<CNetAddr> addr{
                    LookupHost(request.params[0].get_str(), false)};
                if (addr.has_value()) {
                    netAddr = addr.value();
                }
            } else {
                LookupSubNet(request.params[0].get_str(), subNet);
            }

            if (!(isSubnet ? subNet.IsValid() : netAddr.IsValid())) {
                throw JSONRPCError(RPC_CLIENT_INVALID_IP_OR_SUBNET,
                                   "Error: Invalid IP/Subnet");
            }

            if (strCommand == "add") {
                if (isSubnet ? node.banman->IsBanned(subNet)
                             : node.banman->IsBanned(netAddr)) {
                    throw JSONRPCError(RPC_CLIENT_NODE_ALREADY_ADDED,
                                       "Error: IP/Subnet already banned");
                }

                // Use standard bantime if not specified.
                int64_t banTime = 0;
                if (!request.params[2].isNull()) {
                    banTime = request.params[2].getInt<int64_t>();
                }

                bool absolute = false;
                if (request.params[3].isTrue()) {
                    absolute = true;
                }

                if (isSubnet) {
                    node.banman->Ban(subNet, banTime, absolute);
                    if (node.connman) {
                        node.connman->DisconnectNode(subNet);
                    }
                } else {
                    node.banman->Ban(netAddr, banTime, absolute);
                    if (node.connman) {
                        node.connman->DisconnectNode(netAddr);
                    }
                }
            } else if (strCommand == "remove") {
                if (!(isSubnet ? node.banman->Unban(subNet)
                               : node.banman->Unban(netAddr))) {
                    throw JSONRPCError(
                        RPC_CLIENT_INVALID_IP_OR_SUBNET,
                        "Error: Unban failed. Requested address/subnet "
                        "was not previously manually banned.");
                }
            }
            return NullUniValue;
        },
    };
}

static RPCHelpMan listbanned() {
    return RPCHelpMan{
        "listbanned",
        "List all manually banned IPs/Subnets.\n",
        {},
        RPCResult{RPCResult::Type::ARR,
                  "",
                  "",
                  {
                      {RPCResult::Type::OBJ,
                       "",
                       "",
                       {
                           {RPCResult::Type::STR, "address", ""},
                           {RPCResult::Type::NUM_TIME, "banned_until", ""},
                           {RPCResult::Type::NUM_TIME, "ban_created", ""},
                           {RPCResult::Type::STR, "ban_reason", ""},
                       }},
                  }},
        RPCExamples{HelpExampleCli("listbanned", "") +
                    HelpExampleRpc("listbanned", "")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            if (!node.banman) {
                throw JSONRPCError(RPC_DATABASE_ERROR,
                                   "Error: Ban database not loaded");
            }

            banmap_t banMap;
            node.banman->GetBanned(banMap);

            UniValue bannedAddresses(UniValue::VARR);
            for (const auto &entry : banMap) {
                const CBanEntry &banEntry = entry.second;
                UniValue rec(UniValue::VOBJ);
                rec.pushKV("address", entry.first.ToString());
                rec.pushKV("banned_until", banEntry.nBanUntil);
                rec.pushKV("ban_created", banEntry.nCreateTime);

                bannedAddresses.push_back(std::move(rec));
            }

            return bannedAddresses;
        },
    };
}

static RPCHelpMan clearbanned() {
    return RPCHelpMan{
        "clearbanned",
        "Clear all banned IPs.\n",
        {},
        RPCResult{RPCResult::Type::NONE, "", ""},
        RPCExamples{HelpExampleCli("clearbanned", "") +
                    HelpExampleRpc("clearbanned", "")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            if (!node.banman) {
                throw JSONRPCError(
                    RPC_CLIENT_P2P_DISABLED,
                    "Error: Peer-to-peer functionality missing or disabled");
            }

            node.banman->ClearBanned();

            return NullUniValue;
        },
    };
}

static RPCHelpMan setnetworkactive() {
    return RPCHelpMan{
        "setnetworkactive",
        "Disable/enable all p2p network activity.\n",
        {
            {"state", RPCArg::Type::BOOL, RPCArg::Optional::NO,
             "true to enable networking, false to disable"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "The value that was passed in"},
        RPCExamples{""},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            CConnman &connman = EnsureConnman(node);

            connman.SetNetworkActive(request.params[0].get_bool());

            return connman.GetNetworkActive();
        },
    };
}

static RPCHelpMan getnodeaddresses() {
    return RPCHelpMan{
        "getnodeaddresses",
        "Return known addresses, which can potentially be used to find new "
        "nodes in the network.\n",
        {
            {"count", RPCArg::Type::NUM, RPCArg::Default{1},
             "The maximum number of addresses to return. Specify 0 to return "
             "all known addresses."},
            {"network", RPCArg::Type::STR, RPCArg::DefaultHint{"all networks"},
             "Return only addresses of the specified network. Can be one of: " +
                 Join(GetNetworkNames(), ", ") + "."},
        },
        RPCResult{RPCResult::Type::ARR,
                  "",
                  "",
                  {
                      {RPCResult::Type::OBJ,
                       "",
                       "",
                       {
                           {RPCResult::Type::NUM_TIME, "time",
                            "The " + UNIX_EPOCH_TIME +
                                " when the node was last seen"},
                           {RPCResult::Type::NUM, "services",
                            "The services offered by the node"},
                           {RPCResult::Type::STR, "address",
                            "The address of the node"},
                           {RPCResult::Type::NUM, "port",
                            "The port number of the node"},
                           {RPCResult::Type::STR, "network",
                            "The network (" + Join(GetNetworkNames(), ", ") +
                                ") the node connected through"},
                           {RPCResult::Type::STR, "wss_path",
                            /*optional=*/true,
                            "For wss addresses: the WebSocket path dialed"},
                           {RPCResult::Type::NUM, "wss_version",
                            /*optional=*/true,
                            "For wss addresses: the address format version "
                            "(only version 1 is dialed)"},
                       }},
                  }},
        RPCExamples{HelpExampleCli("getnodeaddresses", "8") +
                    HelpExampleCli("getnodeaddresses", "4 \"i2p\"") +
                    HelpExampleCli("-named getnodeaddresses",
                                   "network=onion count=12") +
                    HelpExampleRpc("getnodeaddresses", "8") +
                    HelpExampleRpc("getnodeaddresses", "4, \"i2p\"")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            const CConnman &connman = EnsureConnman(node);

            const int count{request.params[0].isNull()
                                ? 1
                                : request.params[0].getInt<int>()};
            if (count < 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "Address count out of range");
            }

            const std::optional<Network> network{
                request.params[1].isNull()
                    ? std::nullopt
                    : std::optional<Network>{
                          ParseNetwork(request.params[1].get_str())}};
            if (network == NET_UNROUTABLE) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("Network not recognized: %s",
                                             request.params[1].get_str()));
            }
            // returns a shuffled list of CAddress
            const std::vector<CAddress> vAddr{
                connman.GetAddresses(count, /* max_pct */ 0, network)};
            UniValue ret(UniValue::VARR);

            for (const CAddress &addr : vAddr) {
                UniValue obj(UniValue::VOBJ);
                obj.pushKV(
                    "time",
                    int64_t{TicksSinceEpoch<std::chrono::seconds>(addr.nTime)});
                obj.pushKV("services", uint64_t(addr.nServices));
                obj.pushKV("address", addr.ToStringAddr());
                obj.pushKV("port", addr.GetPort());
                obj.pushKV("network", GetNetworkName(addr.GetNetClass()));
                if (addr.IsWSS()) {
                    if (addr.IsDialableWSS()) {
                        obj.pushKV("wss_path", addr.GetWSSPath());
                    }
                    obj.pushKV("wss_version", addr.GetWSSVersion());
                }
                ret.push_back(std::move(obj));
            }
            return ret;
        },
    };
}

static RPCHelpMan addpeeraddress() {
    return RPCHelpMan{
        "addpeeraddress",
        "Add the address of a potential peer to the address manager. This "
        "RPC is for testing only.\n",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO,
             "The IP address of the peer"},
            {"port", RPCArg::Type::NUM, RPCArg::Optional::NO,
             "The port of the peer"},
            {"tried", RPCArg::Type::BOOL, RPCArg::Default{false},
             "If true, attempt to add the peer to the tried addresses table"},
        },
        RPCResult{
            RPCResult::Type::OBJ,
            "",
            "",
            {
                {RPCResult::Type::BOOL, "success",
                 "whether the peer address was successfully added to the "
                 "address manager"},
            },
        },
        RPCExamples{
            HelpExampleCli("addpeeraddress", "\"1.2.3.4\" 8333 true") +
            HelpExampleRpc("addpeeraddress", "\"1.2.3.4\", 8333, true")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            NodeContext &node = EnsureAnyNodeContext(request.context);
            if (!node.addrman) {
                throw JSONRPCError(
                    RPC_CLIENT_P2P_DISABLED,
                    "Error: Address manager functionality missing or disabled");
            }

            const std::string &addr_string{request.params[0].get_str()};
            const uint16_t port{
                static_cast<uint16_t>(request.params[1].getInt<int>())};
            const bool tried{request.params[2].isTrue()};

            UniValue obj(UniValue::VOBJ);
            std::optional<CNetAddr> net_addr{LookupHost(addr_string, false)};
            bool success{false};

            if (net_addr.has_value()) {
                CAddress address{{net_addr.value(), port},
                                 ServiceFlags(NODE_NETWORK)};
                address.nTime = Now<NodeSeconds>();
                // The source address is set equal to the address. This is
                // equivalent to the peer announcing itself.
                if (node.addrman->Add({address}, address)) {
                    success = true;
                    if (tried) {
                        // Attempt to move the address to the tried addresses
                        // table.
                        node.addrman->Good(address);
                    }
                }
            }

            obj.pushKV("success", success);
            return obj;
        },
    };
}

static RPCHelpMan sendmsgtopeer() {
    return RPCHelpMan{
        "sendmsgtopeer",
        "Send a p2p message to a peer specified by id.\n"
        "The message type and body must be provided, the message header will "
        "be generated.\n"
        "This RPC is for testing only.",
        {
            {"peer_id", RPCArg::Type::NUM, RPCArg::Optional::NO,
             "The peer to send the message to."},
            {"msg_type", RPCArg::Type::STR, RPCArg::Optional::NO,
             strprintf("The message type (maximum length %i)",
                       CMessageHeader::MESSAGE_TYPE_SIZE)},
            {"msg", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
             "The serialized message body to send, in hex, without a message "
             "header"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", std::vector<RPCResult>{}},
        RPCExamples{HelpExampleCli("sendmsgtopeer", "0 \"addr\" \"ffffff\"") +
                    HelpExampleRpc("sendmsgtopeer", "0 \"addr\" \"ffffff\"")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            const NodeId peer_id{request.params[0].getInt<int64_t>()};
            const std::string &msg_type{request.params[1].get_str()};
            if (msg_type.size() > CMessageHeader::MESSAGE_TYPE_SIZE) {
                throw JSONRPCError(
                    RPC_INVALID_PARAMETER,
                    strprintf("Error: msg_type too long, max length is %i",
                              CMessageHeader::MESSAGE_TYPE_SIZE));
            }
            auto msg{TryParseHex<uint8_t>(request.params[2].get_str())};
            if (!msg.has_value()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "Error parsing input for msg");
            }

            NodeContext &node = EnsureAnyNodeContext(request.context);
            CConnman &connman = EnsureConnman(node);

            CSerializedNetMsg msg_ser;
            msg_ser.data = msg.value();
            msg_ser.m_type = msg_type;

            bool success = connman.ForNode(peer_id, [&](CNode *node) {
                connman.PushMessage(node, std::move(msg_ser));
                return true;
            });

            if (!success) {
                throw JSONRPCError(RPC_MISC_ERROR,
                                   "Error: Could not send message to peer");
            }

            UniValue ret{UniValue::VOBJ};
            return ret;
        },
    };
}

void RegisterNetRPCCommands(CRPCTable &t) {
    // clang-format off
    static const CRPCCommand commands[] = {
        //  category            actor (function)
        //  ------------------  ----------------------
        { "network",            getconnectioncount,      },
        { "network",            getwebtransportinfo,     },
        { "network",            ping,                    },
        { "network",            getpeerinfo,             },
        { "network",            addnode,                 },
        { "network",            disconnectnode,          },
        { "network",            getaddednodeinfo,        },
        { "network",            getnettotals,            },
        { "network",            getnetworkinfo,          },
        { "network",            setban,                  },
        { "network",            listbanned,              },
        { "network",            clearbanned,             },
        { "network",            setnetworkactive,        },
        { "network",            getnodeaddresses,        },
        { "hidden",             addconnection,           },
        { "hidden",             addpeeraddress,          },
        { "hidden",             sendmsgtopeer            },
        { "hidden",             getnetworksizeinfo,      },
    };
    // clang-format on
    for (const auto &c : commands) {
        t.appendCommand(c.name, &c);
    }
}
