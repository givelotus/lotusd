// Copyright (c) 2015-2016 The Bitcoin Core developers
// Copyright (c) 2018-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_HTTPSERVER_H
#define BITCOIN_HTTPSERVER_H

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <chrono>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

static const int DEFAULT_HTTP_THREADS = 4;
//! Every waiting miner asks for work, and may send a share, at the moment a
//! block arrives: as many requests as DEFAULT_POOL_MAX_LONGPOLL miners send.
static const int DEFAULT_HTTP_WORKQUEUE = 4096;
static const int DEFAULT_HTTP_SERVER_TIMEOUT = 30;
//! Maximum concurrent /pool/jobs long-poll waiters decoupled from workqueue.
static const int DEFAULT_POOL_MAX_LONGPOLL = 4096;
//! Threads doing socket I/O, TLS and WebSocket framing for the HTTP server.
static const int DEFAULT_HTTP_IO_THREADS = 2;
static const bool DEFAULT_HTTP_TLS_EPHEMERAL = true;
static const bool DEFAULT_HTTP_TLS_MUTUAL = false;
static const char *const HTTP_TLS_CERT_FILENAME = "node_tls_cert.pem";
static const char *const HTTP_TLS_KEY_FILENAME = "node_tls_key.pem";
//! Replies at least this large are zstd-compressed if the client accepts it.
static const size_t HTTP_ZSTD_MIN_REPLY_SIZE = 512;
//! Offer HTTP/2 (ALPN h2) on TLS listeners, in builds with HTTP/2
static const bool DEFAULT_HTTP2 = true;
//! HTTP/2 per-connection limits (see doc/http2.md)
static const int64_t DEFAULT_HTTP2_MAX_STREAMS = 100;
static const int64_t DEFAULT_HTTP2_MAX_HEADER_LIST_SIZE = 16384;
static const int64_t DEFAULT_HTTP2_MAX_FRAME_SIZE = 16384;
static const int64_t DEFAULT_HTTP2_STREAM_WINDOW = 1 << 20;
static const int64_t DEFAULT_HTTP2_CONNECTION_WINDOW = 8 << 20;
static const int64_t DEFAULT_HTTP2_RESET_BURST = 200;
static const int64_t DEFAULT_HTTP2_RESET_RATE = 33;
static const int64_t DEFAULT_HTTP2_MAX_CONTINUATIONS = 8;
//! Serve /chronik/* (incl. /chronik/ws) on the RPC port when Chronik is on.
static const bool DEFAULT_CHRONIK_PUBLIC_ON_RPC_PORT = true;

/**
 * Opaque token kept for source compatibility with code that used to queue
 * libevent timers. It now identifies the HTTP server's Boost.Asio I/O context.
 */
struct event_base;
struct HTTPRequestImpl;
struct WebSocketTransportInfo;
struct bilingual_str;
class CAddress;
class Sock;

class Config;
class CService;
class HTTPRequest;

/**
 * Initialize HTTP server.
 * Call this before RegisterHTTPHandler or EventBase().
 * @param serve_rpc Bind the RPC listeners (-rpcbind/-rpcport). Without
 *     them the server carries P2P WebSocket (and public endpoints) only, for
 *     a listening node run without -server.
 */
bool InitHTTPServer(Config &config, bool serve_rpc = true);

/**
 * Open a P2P listener at `addr`: P2P over WebSocket (and the other public
 * endpoints) for anyone, with TLS detected per connection. If an RPC
 * listener is bound to the same address and port, it is shared: one port
 * then serves P2P to anyone and RPC to -rpcallowip clients. Call after
 * StartHTTPServer.
 */
bool ShareHTTPP2PListener(const CService &addr);

/**
 * Start HTTP server.
 * This is separate from InitHTTPServer to give users race-condition-free time
 * to register their handlers between InitHTTPServer and StartHTTPServer.
 */
void StartHTTPServer();

/** Interrupt HTTP server threads */
void InterruptHTTPServer();

/** Stop HTTP server */
void StopHTTPServer();

/** Handler for requests to a certain HTTP path */
typedef std::function<bool(Config &config, HTTPRequest *req,
                           const std::string &)>
    HTTPRequestHandler;

/** Coroutine handler for requests to a certain HTTP path */
using HTTPAsyncRequestHandler = std::function<boost::asio::awaitable<bool>(
    Config &config, HTTPRequest *req, const std::string &,
    boost::asio::any_io_executor)>;

/**
 * Register handler for prefix.
 * If multiple handlers match a prefix, the first-registered one will
 * be invoked.
 */
void RegisterHTTPHandler(const std::string &prefix, bool exactMatch,
                         const HTTPRequestHandler &handler);

/**
 * Register coroutine handler for prefix.
 * If multiple handlers match a prefix, the first-registered one will
 * be invoked.
 */
void RegisterHTTPAsyncHandler(const std::string &prefix, bool exactMatch,
                              const HTTPAsyncRequestHandler &handler);

/**
 * Serve requests whose URI is `prefix`, or continues it with '/' or '?', on
 * -publicbind listeners (to any client). Only built-in WebSocket/proxy
 * endpoints use this; on the RPC listeners they still require -rpcallowip.
 * Call before StartHTTPServer.
 */
void RegisterPublicHTTPPrefix(const std::string &prefix);

/**
 * Receives P2P peers connecting over WebSocket (/p2p/ws): CConnman's end of
 * the socketpair bridged to the WebSocket, the peer's address, our address,
 * and the transport details shared with the bridge.
 */
using P2PWebSocketAcceptor = std::function<void(
    std::unique_ptr<Sock> &&sock, const CAddress &addr,
    const CAddress &addr_bind, std::shared_ptr<WebSocketTransportInfo> info)>;

/**
 * Serve a connection accepted on the P2P port that starts like HTTP or TLS
 * (nothing read yet): the P2P WebSocket endpoint only, with TLS detected as
 * on -publicbind; anything else gets 404 or the -publicfallback site, never
 * RPC, REST, wallet, Chronik or health checks. It must reach the WebSocket
 * upgrade within -p2pporthandshaketimeout, and at most MAX_P2P_PORT_PENDING
 * such connections (MAX_P2P_PORT_PENDING_PER_ADDR from one address) wait
 * at once; others are closed. Takes ownership of the socket. Thread-safe.
 */
void HandOffP2PPortConnection(std::unique_ptr<Sock> &&sock,
                              const CService &peer, const CService &local);

/**
 * Set (or clear, with nullptr) the receiver of /p2p/ws peers. While unset,
 * /p2p/ws upgrades are answered with 503. Thread-safe.
 */
void SetP2PWebSocketAcceptor(P2PWebSocketAcceptor acceptor);

/**
 * Readiness of the node for /readyz and /healthz: "" when ready to serve,
 * else a short reason ("initial block download", "no peers").
 */
using HTTPReadinessCheck = std::function<std::string()>;

/**
 * Set (or clear, with nullptr) the readiness check. While unset, /readyz
 * answers 503 "starting". Thread-safe.
 */
void SetHTTPReadinessCheck(HTTPReadinessCheck check);

/**
 * The RPC user whose valid credentials a request's Authorization header
 * value carries, if any. Only such a request may send a body above
 * MIN_SUPPORTED_BODY_SIZE (see HTTPBodyLimit).
 */
using HTTPBodyAuthorizer =
    std::function<std::optional<std::string>(const std::string &)>;

/** Set (or clear, with nullptr) the body authorizer. Thread-safe. */
void SetHTTPBodyAuthorizer(HTTPBodyAuthorizer authorizer);

/**
 * Check an Authorization header value with the body authorizer: the RPC
 * user, if the credentials are valid. A request's credentials are checked
 * once (HTTPRequest::AuthorizedUser reuses this result).
 */
std::optional<std::string> HTTPAuthorize(const std::string &authorization);

/**
 * The largest request body accepted from a request with (authorized) or
 * without valid RPC credentials: MIN_SUPPORTED_BODY_SIZE (32 MiB) without,
 * and no limit with them, so submitblock takes the hex of any block (a
 * block's size has no ceiling). No block size setting moves it. Either way
 * the body is reserved as it arrives, not by its declared length.
 */
uint64_t HTTPBodyLimit(bool authorized);

/** Unregister handler for prefix */
void UnregisterHTTPHandler(const std::string &prefix, bool exactMatch);

/** Release/reacquire an HTTP workqueue slot while a coroutine is suspended. */
bool HTTPTryReleaseWorkQueueSlot() noexcept;
void HTTPAcquireWorkQueueSlot() noexcept;

/**
 * Acquire/release a bounded /pool/jobs long-poll waiter slot decoupled from
 * HTTPCoroutinePool active capacity (-poolmaxlongpoll).
 */
bool HTTPTryAcquirePoolLongPollSlot() noexcept;
void HTTPReleasePoolLongPollSlot() noexcept;
size_t HTTPActivePoolLongPollCount() noexcept;
bool IsHTTPServerInterrupted() noexcept;

class HTTPScopedWaitSuspension {
    const bool m_suspended{HTTPTryReleaseWorkQueueSlot()};

public:
    HTTPScopedWaitSuspension() noexcept = default;
    ~HTTPScopedWaitSuspension() noexcept {
        if (m_suspended) {
            HTTPAcquireWorkQueueSlot();
        }
    }
    explicit operator bool() const noexcept { return m_suspended; }
    HTTPScopedWaitSuspension(const HTTPScopedWaitSuspension &) = delete;
    HTTPScopedWaitSuspension &
    operator=(const HTTPScopedWaitSuspension &) = delete;
};

class HTTPScopedPoolLongPoll {
public:
    HTTPScopedPoolLongPoll() noexcept
        : m_acquired(HTTPTryAcquirePoolLongPollSlot()) {}
    ~HTTPScopedPoolLongPoll() noexcept {
        if (m_acquired) {
            HTTPReleasePoolLongPollSlot();
        }
    }
    bool Acquired() const noexcept { return m_acquired; }
    HTTPScopedPoolLongPoll(const HTTPScopedPoolLongPoll &) = delete;
    HTTPScopedPoolLongPoll &operator=(const HTTPScopedPoolLongPoll &) = delete;

private:
    bool m_acquired{false};
};

/** Return the HTTP coroutine thread pool executor if running. */
boost::asio::any_io_executor GetHTTPThreadPoolExecutor();

/**
 * Return an opaque, non-null token for the HTTP server's I/O context once the
 * server is initialized. This can be passed to HTTPEvent to queue timers or
 * cross-thread triggers.
 */
struct event_base *EventBase();

/**
 * Parse a raw HTTP/1.1 request (request line, headers and body). Returns
 * nullptr if it is not a complete, valid request. The returned request is not
 * connected to any client: replies are discarded. Used by tests and fuzzers.
 */
std::unique_ptr<HTTPRequest> ParseHTTPRequestForTesting(const std::string &raw);
/**
 * The body capacity the HTTP/1 request parser holds after reading `raw` (a
 * request, possibly incomplete), for tests.
 */
uint64_t HTTPBodyCapacityForTesting(const std::string &raw);
/**
 * The scheme (HTTPRequest::GetScheme) of the raw request `raw` received on a
 * connection with these properties (see HTTPConnectionInfo), for tests.
 */
std::string HTTPSchemeForTesting(const std::string &raw, bool is_tls,
                                 bool tcp_peer_trusted, bool proxy_tls,
                                 bool from_trusted_proxy);

namespace http2 {
class ServerSession;
}

/** Check graceful end with a pending write using an in-memory HTTP/2 tunnel. */
bool CheckH2TunnelEndForTesting(http2::ServerSession &session,
                               int32_t stream_id);

/** Check stream-local abort with pending I/O using an in-memory tunnel. */
bool CheckH2TunnelAbortForTesting(http2::ServerSession &session,
                                 int32_t stream_id);

/** Check an in-memory tunnel write spanning several bounded DATA chunks. */
bool CheckH2TunnelShortWritesForTesting(
    http2::ServerSession &session, int32_t stream_id,
    std::string_view initial, std::string_view payload,
    const std::function<void()> &drain);

/**
 * In-flight HTTP request.
 * Thin C++ wrapper around a Boost.Beast request and its pending response.
 */
class HTTPRequest {
private:
    std::unique_ptr<HTTPRequestImpl> m_impl;
    bool replySent;

public:
    explicit HTTPRequest(std::unique_ptr<HTTPRequestImpl> impl,
                         bool replySent = false);
    ~HTTPRequest();

    enum RequestMethod { UNKNOWN, GET, POST, HEAD, PUT, OPTIONS };

    /** Get requested URI */
    std::string GetURI() const;

    /** Get CService (address:ip) for the origin of the http request */
    CService GetPeer() const;

    /** Get request method */
    RequestMethod GetRequestMethod() const;

    /** Whether the request arrived over TLS (https:// or wss://) */
    bool IsTLS() const;

    /**
     * The scheme the client used: "https" over TLS, or when a -trustedproxy
     * says so, in its PROXY header or, when it is the peer speaking HTTP,
     * in the right-most X-Forwarded-Proto value; otherwise "http".
     */
    std::string GetScheme() const;

    /**
     * Hex SHA-256 fingerprint of the TLS client certificate, or an empty
     * string if none was presented (see -tlsmutual).
     */
    std::string GetClientCertFingerprint() const;

    /**
     * Get the query parameter value from request uri for a specified key, or
     * std::nullopt if the key is not found.
     *
     * If the query string contains duplicate keys, the first value is
     * returned. Many web frameworks would instead parse this as an array of
     * values, but this is not (yet) implemented as it is currently not needed
     * in any of the endpoints.
     *
     * @param[in] key represents the query parameter of which the value is
     *                returned
     */
    std::optional<std::string> GetQueryParameter(const std::string &key) const;

    /**
     * Get the request header specified by hdr, or an empty string.
     * Return a pair (isPresent,string).
     */
    std::pair<bool, std::string> GetHeader(const std::string &hdr) const;

    /**
     * The RPC user whose valid credentials the Authorization header
     * carries, if any. Checked once per request: the server may have
     * checked them already, to bound the body.
     */
    std::optional<std::string> AuthorizedUser();

    /**
     * Read request body. A "Content-Encoding: zstd" body is decompressed.
     *
     * @note As this consumes the underlying buffer, call this only once.
     * Repeated calls will return an empty string.
     */
    std::string ReadBody();

    /**
     * Write output header.
     *
     * @note call this before calling WriteErrorReply or Reply.
     */
    void WriteHeader(const std::string &hdr, const std::string &value);

    /**
     * Write HTTP reply.
     * nStatus is the HTTP status code to send.
     * strReply is the body of the reply. Keep it empty to send a standard
     * message. Replies of at least HTTP_ZSTD_MIN_REPLY_SIZE bytes are sent
     * with "Content-Encoding: zstd" when the client's Accept-Encoding allows
     * it and no Content-Encoding header was written.
     * Pass an rvalue (e.g. std::move) to hand the body over without copying.
     *
     * @note Can be called only once. As this will give the request back to the
     * main thread, do not call any other HTTPRequest methods after calling
     * this.
     */
    void WriteReply(int nStatus, std::string strReply = "");
};

/**
 * Get the query parameter value from request uri for a specified key, or
 * std::nullopt if the key is not found.
 *
 * If the query string contains duplicate keys, the first value is returned.
 * Many web frameworks would instead parse this as an array of values, but
 * this is not (yet) implemented as it is currently not needed in any of the
 * endpoints.
 *
 * Helper function for HTTPRequest::GetQueryParameter.
 *
 * @param[in] uri is the entire request uri
 * @param[in] key represents the query parameter of which the value is returned
 */
std::optional<std::string> GetQueryParameterFromUri(const char *uri,
                                                    const std::string &key);

/** Event handler closure */


/**
 * Event class. This can be used either as a cross-thread trigger or as a
 * timer.
 */
class HTTPEvent {
public:
    /**
     * Create a new event.
     * deleteWhenTriggered deletes this event object after the event is
     * triggered (and the handler called)
     * handler is the handler to call when the event is triggered.
     */
    HTTPEvent(struct event_base *base, bool deleteWhenTriggered,
              const std::function<void()> &handler);
    ~HTTPEvent();

    /**
     * Trigger the event. If tv is 0, trigger it immediately. Otherwise trigger
     * it after the given time has elapsed.
     */
    void trigger(struct timeval *tv);

    bool deleteWhenTriggered;
    std::function<void()> handler;

private:
    struct State;
    std::shared_ptr<State> m_state;
};

/**
 * Chronik on the HTTP server (-chronikpubliconrpcport).
 *
 * The running Chronik implementation registers handlers that serve /chronik
 * requests and /chronik/ws WebSocket sessions in process, with the client
 * address seen on the HTTP server's socket. Public-prefix rules, TLS, zstd
 * compression, response framing and WebSocket pings stay the HTTP server's.
 * Without handlers, /chronik answers 503. The types carry no Chronik
 * dependency.
 */
struct InProcessHTTPRequest {
    std::string method;
    //! Target with the /chronik prefix stripped (starts with '/')
    std::string target;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    //! Real client address, without port
    std::string peer_ip;
};

struct InProcessHTTPResponse {
    int status{200};
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
};

/** Server side of an in-process WebSocket session; thread-safe. */
class InProcessWebSocket {
public:
    virtual ~InProcessWebSocket() = default;
    //! Queue a binary message (non-blocking)
    virtual void SendBinary(std::string msg) = 0;
    //! Close with a normal closure
    virtual void Close() = 0;
    //! Restart the idle-ping timer
    virtual void NotifyActivity() = 0;
};

/**
 * Receiver of one in-process WebSocket session. Called on HTTP server I/O
 * threads, one call at a time and in order, so it must not block. OnClosed is
 * called exactly once, last.
 */
class InProcessWebSocketHandler {
public:
    virtual ~InProcessWebSocketHandler() = default;
    virtual void OnBinary(std::string msg) = 0;
    virtual void OnText() = 0;
    virtual void OnClosed() = 0;
};

struct ChronikInProcessHandlers {
    /**
     * Handle a request; `done` is called exactly once, from any thread. Must
     * not block.
     */
    std::function<void(InProcessHTTPRequest,
                       std::function<void(InProcessHTTPResponse)>)>
        http;
    /**
     * For an upgrade request to /chronik/ws...: the extra headers of the 101
     * response if it is a valid WebSocket upgrade, nullopt to serve it as an
     * HTTP request instead.
     */
    std::function<std::optional<std::vector<std::pair<std::string, std::string>>>(
        const InProcessHTTPRequest &)>
        ws_check;
    //! Create the handler of an accepted session
    std::function<std::unique_ptr<InProcessWebSocketHandler>(
        std::shared_ptr<InProcessWebSocket>, const std::string &peer_ip)>
        ws_open;
    std::chrono::milliseconds ws_ping_interval{std::chrono::seconds{45}};
    std::string ws_ping_payload;
    size_t ws_max_message_size{20000};
    bool ws_outbound_budget{true};
};

/**
 * Serve /chronik with `handlers` (nullptr: answer 503 again). Clearing also
 * closes the open /chronik/ws sessions.
 */
void SetChronikInProcessHandlers(
    std::shared_ptr<const ChronikInProcessHandlers> handlers);

#endif // BITCOIN_HTTPSERVER_H
