// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Synthetic Snowstorm peers for one real node (contrib/bench/snowstorm-sustained/peers.py).
//
// The peers are real snowstorm::v2::SnowstormNode instances of the unchanged
// core, each behind a small host loop written here: bodies are pre-validated,
// so a peer admits a transaction by handing its core a TxAdmitted. The peers
// poll each other in process and reach the node over real P2P: each peer
// listens on its own 127.0.0.1 port, the node dials it (addnode onetry), and
// the connection is the node's own transport, p2p-v2 frames over WebSocket at
// /p2p/ws. The server side of the upgrade is the node's: the Beast accept the
// node's HTTP server does, p2pws::NegotiateP2PCompression and
// p2pws::ConfigureP2PWebSocket, then a server-role WebSocketSock. Frames are
// made by P2PV2TransportSerializer, NetMsg::Make, snowstorm_net and the core.
//
//   snowstorm-peers fanout COINS_IN FANOUT FEE TXS_OUT COINS_OUT
//       One version 7 transaction per input coin, splitting it into FANOUT
//       equal native OP_TRUE outputs. Writes the transactions as hex lines and
//       the new coins. Nothing is signed.
//   snowstorm-peers run key=value...
//       The load and the peers. The load is either a prebuilt stream of
//       length-prefixed serialized transactions (stream=PATH, as written by
//       `snowstorm-sustained stream`, e.g. signed payments), or version 7
//       OP_TRUE chains built here over coins=PATH. See Run() for the other
//       keys; an unknown key is an error. Commands on stdin, one per line:
//         start                 begin offering transactions
//         tip HASH HEIGHT       the node's new tip: fetch the block from the
//                               node, drop what it mined, reset every core
//         stats PATH            write the statistics JSON
//         quit                  write the statistics JSON (stats=) and exit
//       Lines on stdout: "LISTEN p1,p2,...", "CONNECTED j" for each peer
//       the node has announced Snowstorm to, "FEED_READY", "TIP HASH"
//       when the cores were reset to it, "FEED_DONE".
//
// Coin files hold one coin per line: txid (hex, display order), output index,
// value in atoms.

#include <chainparams.h>
#include <config.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <core_io.h>
#include <crypto/common.h>
#include <node/snowstorm_root.h>
#include <lotus_v2/transaction.h>
#include <net.h>
#include <net/snowstorm_net.h>
#include <net/txrelay_index.h>
#include <net_websocket_bridge.h>
#include <net_websocket_dialer.h>
#include <net_websocket_sock.h>
#include <netaddress.h>
#include <netbase.h>
#include <netmessagemaker.h>
#include <node/protocol_version.h>
#include <node/snowstorm.h>
#include <node/snowstorm_policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <primitives/v2_outputs.h>
#include <protocol.h>
#include <random.h>
#include <streams.h>
#include <uint256.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/translation.h>

#include <snowstorm/short_id.h>
#include <snowstorm/v2/node.h>

#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/http.hpp>

#include <fcntl.h>
#include <mach/mach.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/resource.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <queue>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <variant>
#include <vector>

const std::function<std::string(const char *)> G_TRANSLATION_FUN = nullptr;

namespace {

namespace ss = snowstorm::v2;
using Clock = std::chrono::steady_clock;
const Clock::time_point g_t0{Clock::now()};

int64_t NowUs() {
    return std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - g_t0).count();
}

uint64_t Mix(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

struct Rng {
    uint64_t s;
    uint64_t Next() { return Mix(s++); }
    //! Uniform in [lo, hi]
    int64_t Range(int64_t lo, int64_t hi) {
        return hi <= lo ? lo : lo + int64_t(Next() % uint64_t(hi - lo + 1));
    }
};

// ---------------------------------------------------------------------------
// Coins and transactions

struct Coin {
    COutPoint outpoint;
    int64_t value{0};
};

std::vector<Coin> ReadCoins(const std::string &path) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("can't read " + path);
    std::vector<Coin> coins;
    std::string txid;
    uint32_t n;
    int64_t value;
    while (in >> txid >> n >> value) {
        coins.push_back({COutPoint(TxId(uint256S(txid)), n), value});
    }
    return coins;
}

/** A version 7 spend of `coin` to `outputs` equal native OP_TRUE outputs: nothing to sign. */
CTransactionRef OpTrueSpend(const Coin &coin, uint32_t outputs, int64_t fee) {
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    CTxIn in(coin.outpoint, CScript(), CTxIn::SEQUENCE_FINAL);
    in.nFlags = 1;
    lotus::v2::BranchWitness witness;
    witness.script = {V2_OP_TRUE};
    in.vWitnesses = {witness};
    mtx.vin.push_back(in);
    const int64_t each{(coin.value - fee) / int64_t(outputs)};
    if (each <= 0) throw std::runtime_error("coin too small for its fee");
    for (uint32_t i = 0; i < outputs; ++i) mtx.vout.push_back(OpTrueOutput(each * SATOSHI));
    return MakeTransactionRef(std::move(mtx));
}

int Fanout(char **argv) {
    const auto coins{ReadCoins(argv[2])};
    const uint32_t fanout = std::stoul(argv[3]);
    const int64_t fee = std::stoll(argv[4]);
    std::ofstream txs(argv[5]), out(argv[6]);
    for (const auto &coin : coins) {
        const auto tx{OpTrueSpend(coin, fanout, fee)};
        txs << EncodeHexTx(*tx) << "\n";
        for (uint32_t n = 0; n < tx->vout.size(); ++n) {
            out << tx->GetId().GetHex() << " " << n << " " << tx->vout[n].nValue / SATOSHI << "\n";
        }
    }
    return txs.good() && out.good() ? 0 : 1;
}

// ---------------------------------------------------------------------------
// Options

struct Options {
    std::map<std::string, std::string> kv;
    std::set<std::string> used;
    std::string Str(const std::string &k, const std::string &def = "") {
        used.insert(k);
        auto it{kv.find(k)};
        if (it != kv.end()) return it->second;
        if (def.empty()) throw std::runtime_error("missing option " + k);
        return def;
    }
    int64_t Int(const std::string &k, int64_t def) {
        used.insert(k);
        auto it{kv.find(k)};
        return it == kv.end() ? def : std::stoll(it->second);
    }
    double Real(const std::string &k, double def) {
        used.insert(k);
        auto it{kv.find(k)};
        return it == kv.end() ? def : std::stod(it->second);
    }
};

// ---------------------------------------------------------------------------
// Thread CPU, by role

struct ThreadRecord {
    std::string role;
    mach_port_t port;
};
std::mutex g_threads_mutex;
std::vector<ThreadRecord> g_threads;

void RegisterThread(const std::string &role) {
    std::lock_guard lock{g_threads_mutex};
    g_threads.push_back({role, mach_thread_self()});
}

double ThreadCpuSeconds(mach_port_t port) {
    thread_basic_info_data_t info;
    mach_msg_type_number_t count{THREAD_BASIC_INFO_COUNT};
    if (thread_info(port, THREAD_BASIC_INFO, reinterpret_cast<thread_info_t>(&info), &count) !=
        KERN_SUCCESS) {
        return 0;
    }
    return info.user_time.seconds + info.user_time.microseconds / 1e6 +
           info.system_time.seconds + info.system_time.microseconds / 1e6;
}

std::map<std::string, double> CpuByRole() {
    std::lock_guard lock{g_threads_mutex};
    std::map<std::string, double> out;
    for (const auto &t : g_threads) out[t.role] += ThreadCpuSeconds(t.port);
    return out;
}

double ProcessCpu() {
    rusage u{};
    getrusage(RUSAGE_SELF, &u);
    return u.ru_utime.tv_sec + u.ru_utime.tv_usec / 1e6 + u.ru_stime.tv_sec +
           u.ru_stime.tv_usec / 1e6;
}

uint64_t ProcessRss() {
    mach_task_basic_info_data_t info;
    mach_msg_type_number_t count{MACH_TASK_BASIC_INFO_COUNT};
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, reinterpret_cast<task_info_t>(&info),
                  &count) != KERN_SUCCESS) {
        return 0;
    }
    return info.resident_size;
}

// ---------------------------------------------------------------------------
// P2P links over the node's transport

const Config &Cfg() {
    static GlobalConfig cfg;
    return cfg;
}

struct Link {
    std::shared_ptr<Sock> sock;
    std::unique_ptr<P2PV2TransportDeserializer> rx;
    std::vector<uint8_t> out;
    size_t sent{0};
    bool closed{false};
    size_t Unsent() const { return out.size() - sent; }
};

void Queue(Link &l, CSerializedNetMsg msg) {
    std::vector<uint8_t> header;
    P2PV2TransportSerializer{}.prepareForTransport(Cfg(), msg, header);
    l.out.insert(l.out.end(), header.begin(), header.end());
    l.out.insert(l.out.end(), msg.data.begin(), msg.data.end());
}

CSerializedNetMsg VersionMessage(uint64_t services, int32_t height, const std::string &agent) {
    return NetMsg::Make(NetMsgType::VERSION, PROTOCOL_VERSION, services, int64_t(time(nullptr)),
                        uint64_t(0), WithParams(CNetAddr::V1, CService{}), services,
                        WithParams(CNetAddr::V1, CService{}), FastRandomContext().rand64(), agent,
                        height, true, FastRandomContext().rand64(),
                        Cfg().GetChainParams().GenesisBlock().GetHash());
}

/** Writes what it can, then reads what has arrived and hands each message to `on`. */
template <typename F> void Pump(Link &l, F &&on) {
    if (l.closed) return;
    if (!l.sock->FlushPending()) {
        l.closed = true;
        return;
    }
    if (l.sent < l.out.size()) {
        const auto n = l.sock->Send(l.out.data() + l.sent, l.out.size() - l.sent, MSG_NOSIGNAL);
        if (n > 0) {
            l.sent += n;
        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            l.closed = true;
            return;
        }
        if (l.sent == l.out.size()) {
            l.out.clear();
            l.sent = 0;
        } else if (l.sent > (16u << 20)) {
            l.out.erase(l.out.begin(), l.out.begin() + l.sent);
            l.sent = 0;
        }
    }
    static thread_local std::vector<uint8_t> buf(1 << 20);
    for (int reads = 0; reads < 64; ++reads) {
        const auto n = l.sock->Recv(buf.data(), buf.size(), MSG_DONTWAIT);
        if (n == 0) {
            l.closed = true;
            return;
        }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
            l.closed = true;
            return;
        }
        Span<const uint8_t> bytes{buf.data(), size_t(n)};
        while (!bytes.empty()) {
            if (l.rx->Read(Cfg(), bytes) < 0) {
                l.closed = true;
                return;
            }
            if (!l.rx->Complete()) continue;
            bool reject{false};
            auto m{l.rx->GetMessage(NodeClock::now(), reject)};
            if (reject) continue;
            on(m);
        }
    }
}

/** Dials the node as an inbound peer of it, over p2p-v2 WebSocket at /p2p/ws. */
Link Dial(const std::string &host, uint16_t port, CThreadInterrupt &interrupt, NodeId id) {
    const auto url{ParseWebSocketURL("ws://" + host + ":" + std::to_string(port) + "/p2p/ws")};
    if (!url) throw std::runtime_error("bad URL");
    auto tcp{ConnectDirectly(LookupNumeric(host, port), true)};
    if (!tcp) throw std::runtime_error("connect failed");
    auto ws{GetWebSocketDialer()(std::move(tcp), *url, interrupt)};
    if (!ws || ws->info->compression != P2PWebSocketCompression::P2P_V2) {
        throw std::runtime_error("p2p-v2 upgrade failed");
    }
    Link l;
    l.sock = std::move(ws->sock);
    l.rx = std::make_unique<P2PV2TransportDeserializer>(Cfg(), id);
    return l;
}

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
namespace websocket = beast::websocket;
using tcp = asio::ip::tcp;

/**
 * Accept one /p2p/ws upgrade from the node, as the node's own HTTP server does
 * (AcceptP2PWebSocket in httpserver.cpp), synchronously, and hand the socket to
 * a server-role WebSocketSock with whatever bytes followed the request.
 */
std::unique_ptr<Sock> AcceptP2PWebSocket(tcp::acceptor &acceptor) {
    tcp::socket socket{acceptor.get_executor()};
    acceptor.accept(socket);
    socket.set_option(tcp::no_delay(true));
    beast::flat_buffer buffer;
    http::request<http::string_body> req;
    http::read(socket, buffer, req);
    if (!websocket::is_upgrade(req)) throw std::runtime_error("not a WebSocket upgrade");
    auto [selected, compression] =
        p2pws::NegotiateP2PCompression(req[http::field::sec_websocket_protocol], false);
    if (compression != P2PWebSocketCompression::P2P_V2) {
        throw std::runtime_error("the node offered no p2p-v2");
    }
    {
        websocket::stream<tcp::socket &> ws{socket};
        p2pws::ConfigureP2PWebSocket(ws, beast::role_type::server, false);
        ws.set_option(websocket::stream_base::decorator(
            [selected = selected](websocket::response_type &res) {
                res.set(http::field::sec_websocket_protocol, selected);
            }));
        ws.accept(req);
    }
    const auto leftover{buffer.cdata()};
    std::vector<uint8_t> initial(static_cast<const uint8_t *>(leftover.data()),
                                 static_cast<const uint8_t *>(leftover.data()) + leftover.size());
    const int fd{socket.release()};
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    auto info{std::make_shared<WebSocketTransportInfo>()};
    info->compression = compression;
    return std::make_unique<WebSocketSock>(SOCKET(fd), WebSocketCodec::Role::SERVER, info,
                                           std::make_unique<PlainByteLayer>(), std::move(initial));
}

// ---------------------------------------------------------------------------
// The shared body store: every body offered and not yet mined, under the
// current tip's short ID key.

using Body = std::shared_ptr<const node::SnowstormTxBody>;
struct ArrayHasher {
    size_t operator()(const std::array<uint8_t, 32> &a) const {
        uint64_t v;
        std::memcpy(&v, a.data(), 8);
        return v;
    }
};

struct Store {
    std::shared_mutex mutex;
    snowstorm::TipContext context{};
    snowstorm::ShortIdKey key{};
    struct Entry {
        uint64_t k;
        Body body;
    };
    std::unordered_map<snowstorm::ShortId, Entry> by_short;
    std::unordered_map<snowstorm::TxId, std::pair<uint64_t, snowstorm::ShortId>, ArrayHasher> by_txid;
    std::unique_ptr<std::atomic<uint8_t>[]> mined;
    std::atomic<uint64_t> collisions{0};

    bool Mined(uint64_t k) const { return mined[k].load(std::memory_order_relaxed); }

    std::optional<Entry> Find(const snowstorm::TipContext &ctx, snowstorm::ShortId id) {
        std::shared_lock lock{mutex};
        if (ctx != context) return std::nullopt;
        auto it{by_short.find(id)};
        if (it == by_short.end()) return std::nullopt;
        return it->second;
    }
};
Store g_store;

// ---------------------------------------------------------------------------
// Load generator: OP_TRUE chains, one per coin. Transaction k spends the
// latest output of coin k mod |coins|.

struct Item {
    uint64_t k;
    Body body;
    std::vector<uint8_t> bytes;
};
struct Chunk {
    uint64_t index;
    std::vector<Item> items;
};

constexpr uint64_t CHUNK{1000};

/** Where the offered transactions come from, in chunks of CHUNK in order. */
class Source {
public:
    virtual ~Source() = default;
    /** Chunk `index`, waiting for it. Null past the end. */
    virtual std::unique_ptr<Chunk> Take(uint64_t index) = 0;
    virtual uint64_t total() const = 0;
};

class Generator final : public Source {
public:
    Generator(std::vector<Coin> coins, int64_t fee, unsigned threads, uint64_t total,
              size_t ahead_chunks)
        : m_coins(std::move(coins)), m_fee(fee), m_total(total), m_ahead(ahead_chunks),
          m_queues(threads) {
        if (m_coins.size() % (CHUNK * threads)) {
            throw std::runtime_error("coins must be a multiple of 1000 x gen_threads");
        }
        for (unsigned t = 0; t < threads; ++t) {
            m_threads.emplace_back([this, t, threads] { Run(t, threads); });
        }
    }
    ~Generator() {
        m_stop = true;
        for (auto &q : m_queues) q.cv.notify_all();
        for (auto &t : m_threads) t.join();
    }
    uint64_t total() const override { return m_total; }
    std::unique_ptr<Chunk> Take(uint64_t index) override {
        if (index * CHUNK >= m_total) return nullptr;
        auto &q{m_queues[index % m_queues.size()]};
        std::unique_lock lock{q.mutex};
        q.cv.wait(lock, [&] { return !q.chunks.empty() || m_stop; });
        if (q.chunks.empty()) return nullptr;
        auto chunk{std::move(q.chunks.front())};
        q.chunks.pop_front();
        q.cv.notify_all();
        if (chunk->index != index) throw std::runtime_error("generator order");
        return chunk;
    }

private:
    struct Q {
        std::mutex mutex;
        std::condition_variable cv;
        std::deque<std::unique_ptr<Chunk>> chunks;
    };
    void Run(unsigned t, unsigned threads) {
        RegisterThread("generator");
        for (uint64_t index = t; index * CHUNK < m_total && !m_stop; index += threads) {
            auto chunk{std::make_unique<Chunk>()};
            chunk->index = index;
            const uint64_t first{index * CHUNK};
            const uint64_t end{std::min(m_total, first + CHUNK)};
            chunk->items.reserve(end - first);
            for (uint64_t k = first; k < end; ++k) {
                Coin &coin{m_coins[k % m_coins.size()]};
                auto tx{OpTrueSpend(coin, 1, m_fee)};
                coin = {COutPoint(tx->GetId(), 0), tx->vout[0].nValue / SATOSHI};
                DataStream s{};
                s << *tx;
                Item item;
                item.k = k;
                item.bytes.assign(UCharCast(s.data()), UCharCast(s.data()) + s.size());
                item.body = std::make_shared<const node::SnowstormTxBody>(std::move(tx));
                chunk->items.push_back(std::move(item));
            }
            auto &q{m_queues[t]};
            std::unique_lock lock{q.mutex};
            q.cv.wait(lock, [&] { return q.chunks.size() < m_ahead || m_stop; });
            q.chunks.push_back(std::move(chunk));
            q.cv.notify_all();
        }
    }
    std::vector<Coin> m_coins;
    const int64_t m_fee;
    const uint64_t m_total;
    const size_t m_ahead;
    std::vector<Q> m_queues;
    std::vector<std::thread> m_threads;
    std::atomic<bool> m_stop{false};
};

/**
 * A prebuilt stream of length-prefixed serialized transactions, as
 * `snowstorm-sustained stream` writes it (signed spends, e.g. the payments
 * shape), read ahead on one thread. Transaction k is the k-th of the file.
 */
class StreamSource final : public Source {
public:
    StreamSource(const std::string &path, uint64_t limit, size_t ahead_chunks)
        : m_in(path, std::ios::binary), m_limit(limit), m_ahead(ahead_chunks) {
        if (!m_in) throw std::runtime_error("can't read " + path);
        m_thread = std::thread([this] { Run(); });
    }
    ~StreamSource() override {
        m_stop = true;
        m_cv.notify_all();
        m_thread.join();
    }
    uint64_t total() const override { return m_limit; }
    std::unique_ptr<Chunk> Take(uint64_t index) override {
        std::unique_lock lock{m_mutex};
        m_cv.wait(lock, [&] { return !m_chunks.empty() || m_end || m_stop; });
        if (m_chunks.empty()) return nullptr;
        auto chunk{std::move(m_chunks.front())};
        m_chunks.pop_front();
        m_cv.notify_all();
        if (chunk->index != index) throw std::runtime_error("stream order");
        return chunk;
    }

private:
    void Run() {
        RegisterThread("generator");
        uint64_t k{0};
        for (uint64_t index = 0; !m_stop && k < m_limit; ++index) {
            auto chunk{std::make_unique<Chunk>()};
            chunk->index = index;
            while (chunk->items.size() < CHUNK && k < m_limit) {
                uint32_t size;
                if (!m_in.read(reinterpret_cast<char *>(&size), 4)) break;
                Item item;
                item.k = k++;
                item.bytes.resize(size);
                if (!m_in.read(reinterpret_cast<char *>(item.bytes.data()), size)) {
                    std::cerr << "truncated stream: ends after " << k - 1 << " transactions\n";
                    break;
                }
                CMutableTransaction mtx;
                DataStream s{item.bytes};
                s >> mtx;
                item.body = std::make_shared<const node::SnowstormTxBody>(
                    MakeTransactionRef(std::move(mtx)));
                chunk->items.push_back(std::move(item));
            }
            const bool last{chunk->items.size() < CHUNK || k >= m_limit};
            std::unique_lock lock{m_mutex};
            if (!chunk->items.empty()) {
                m_cv.wait(lock, [&] { return m_chunks.size() < m_ahead || m_stop; });
                m_chunks.push_back(std::move(chunk));
            }
            if (last) break;
            m_cv.notify_all();
        }
        std::lock_guard lock{m_mutex};
        m_end = true;
        m_cv.notify_all();
    }
    std::ifstream m_in;
    const uint64_t m_limit;
    const size_t m_ahead;
    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::deque<std::unique_ptr<Chunk>> m_chunks;
    bool m_end{false};
    std::atomic<bool> m_stop{false};
    std::thread m_thread;
};

// ---------------------------------------------------------------------------
// The model

struct Model {
    //! Synthetic peer identities, each with its own connection to the node
    int peers{37};
    //! Core instances; identity j runs on core j % cores
    int cores{37};
    int workers{12};
    //! Per (peer, batch of offered transactions) arrival delay, uniform, us
    int64_t prop_min{20000}, prop_max{200000};
    //! Per (peer, transaction) chance, per million, that it never arrives by
    //! propagation, so the peer must fetch it through reconciliation
    uint64_t miss_ppm{5000};
    //! One-way latency of each peer identity, uniform per identity, us. Two
    //! peers are their mean apart; the node is that identity's latency away.
    int64_t lat_min{5000}, lat_max{40000};
    //! Per reply frame (match, reply, diff, abstain, repair reply), per million:
    //! dropped, or delayed by late_us more
    uint64_t drop_ppm{10000}, late_ppm{20000};
    int64_t late_us{1000000};
    uint64_t seed{1};
    uint64_t max_set{65536};
    int64_t idle_poll_us{1000000};
    std::vector<int64_t> lat;

    int HostOf(int identity) const { return identity % cores; }
    int WorkerOf(int core) const { return core % workers; }
    int64_t Between(int core, int identity) const { return (lat[core] + lat[identity]) / 2; }
};
Model g_model;

constexpr snowstorm::PeerId OUT_BASE{1};
constexpr snowstorm::PeerId IN_BASE{1000};
constexpr snowstorm::PeerId LOT_BASE{100000};

snowstorm::PeerId OutPeer(int identity) { return OUT_BASE + identity; }
snowstorm::PeerId InPeer(int from_core, int identity) { return IN_BASE + from_core * 64 + identity; }
snowstorm::PeerId LotusPeer(int identity) { return LOT_BASE + identity; }

constexpr size_t EVENT_KINDS{12};
const char *const EVENT_NAMES[EVENT_KINDS]{
    "tx_admitted", "tx_removed", "body_outcome", "peer_connected", "peer_disconnected",
    "wire_message", "timer", "cut_request", "tip_changed", "journal_overflowed",
    "mempool_resync", "hold_space"};

struct CoreCounters {
    std::atomic<uint64_t> calls[EVENT_KINDS]{}, call_us[EVENT_KINDS]{};
    std::atomic<uint64_t> errors[16]{};
    std::atomic<uint64_t> misbehaved[16]{};
    std::atomic<uint64_t> anomalies{0}, frozen_batches{0}, frozen_entries{0}, epoch{0},
        sends{0}, send_bytes{0}, to_node{0}, dropped{0}, late{0}, fetches{0}, fetch_found{0},
        fetch_not_found{0}, admitted{0}, missed{0}, cuts{0}, evictable{0}, tips{0},
        live{0}, max_apply_us{0}, frozen_absent{0};
};

struct Core {
    int index{0};
    std::unique_ptr<ss::SnowstormNode> node;
    snowstorm::Time last{0};
    std::set<snowstorm::Time> timers;
    uint64_t seq{0}, incarnation{0};
    std::vector<uint64_t> admitted_bits;
    struct Live {
        Body body;
        ss::Incarnation incarnation;
        uint64_t k;
    };
    std::vector<Live> live;
    snowstorm::TipContext context{};
    std::vector<int> identities;
    CoreCounters c;

    bool Admitted(uint64_t k) const { return admitted_bits[k >> 6] >> (k & 63) & 1; }
    void MarkAdmitted(uint64_t k) { admitted_bits[k >> 6] |= uint64_t{1} << (k & 63); }
};

std::vector<std::unique_ptr<Core>> g_cores;

// Work posted to a worker.
struct Batch {
    int64_t at;
    std::vector<std::pair<uint64_t, Body>> items;
};
struct EvWireIn {
    int core;
    snowstorm::PeerId from;
    std::vector<uint8_t> bytes;
};
struct EvAdmit {
    int core;
    std::shared_ptr<const Batch> batch;
};
struct EvFetchDone {
    int core;
    snowstorm::FetchId fetch;
    snowstorm::ShortId id;
    snowstorm::TipContext context;
};
struct EvTip {
    snowstorm::TipContext context;
    snowstorm::ShortIdKey key;
};
struct EvConnect {
    int core;
    snowstorm::PeerId peer;
    snowstorm::Time rtt;
    bool pollable;
    bool connect;
};
struct EvBatch {
    std::shared_ptr<const Batch> batch;
};
using Payload = std::variant<EvWireIn, EvAdmit, EvFetchDone, EvTip, EvConnect, EvBatch>;
struct Pending {
    int64_t due;
    uint64_t order;
    Payload payload;
    bool operator>(const Pending &o) const {
        return due != o.due ? due > o.due : order > o.order;
    }
};

// Frames for the node, sent by the link thread when due.
struct Outgoing {
    int64_t due;
    uint64_t order;
    int identity;
    CSerializedNetMsg msg;
    bool operator>(const Outgoing &o) const {
        return due != o.due ? due > o.due : order > o.order;
    }
};
std::mutex g_out_mutex;
std::vector<Outgoing> g_out;
std::atomic<uint64_t> g_out_order{0};

void PostToNode(int identity, int64_t due, CSerializedNetMsg msg) {
    std::lock_guard lock{g_out_mutex};
    g_out.push_back({due, g_out_order++, identity, std::move(msg)});
}

class Worker;
//! Workers live until the process exits.
std::vector<Worker *> g_workers;
std::atomic<bool> g_stop{false};

class Worker {
public:
    explicit Worker(int index) : m_index(index), m_rng{Mix(g_model.seed * 1000 + index)} {}

    void Post(Pending p) {
        {
            std::lock_guard lock{m_mutex};
            m_inbox.push_back(std::move(p));
        }
        m_cv.notify_one();
    }
    void Post(int64_t due, Payload payload) { Post({due, m_order++, std::move(payload)}); }

    void Start() {
        m_thread = std::thread([this] { Run(); });
    }
    void Join() {
        m_cv.notify_all();
        if (m_thread.joinable()) m_thread.join();
    }
    std::vector<Core *> cores;
    std::atomic<uint64_t> lag_max_us{0}, lag_sum_us{0}, lag_items{0}, heap_high{0};

private:
    void Local(int64_t due, Payload payload) {
        m_heap.push({due, m_order++, std::move(payload)});
    }

    void Run() {
        RegisterThread("cores");
        std::vector<Pending> taken;
        while (!g_stop) {
            {
                std::unique_lock lock{m_mutex};
                if (m_inbox.empty()) {
                    int64_t wake{NowUs() + 2000};
                    if (!m_heap.empty()) wake = std::min(wake, m_heap.top().due);
                    for (Core *c : cores) {
                        if (!c->timers.empty()) wake = std::min(wake, *c->timers.begin());
                    }
                    const int64_t wait{wake - NowUs()};
                    if (wait > 50) {
                        m_cv.wait_for(lock, std::chrono::microseconds{wait});
                    }
                }
                taken.swap(m_inbox);
            }
            for (auto &p : taken) {
                if (auto *b = std::get_if<EvBatch>(&p.payload)) {
                    // Each peer gets the batch after its own propagation delay.
                    for (Core *c : cores) {
                        Local(b->batch->at + m_rng.Range(g_model.prop_min, g_model.prop_max),
                              EvAdmit{c->index, b->batch});
                    }
                } else {
                    m_heap.push(std::move(p));
                }
            }
            taken.clear();
            heap_high = std::max<uint64_t>(heap_high, m_heap.size());
            const int64_t now{NowUs()};
            size_t done{0};
            while (!m_heap.empty() && m_heap.top().due <= now && done < 4096) {
                Pending p{std::move(const_cast<Pending &>(m_heap.top()))};
                m_heap.pop();
                const int64_t lag{NowUs() - p.due};
                lag_sum_us += uint64_t(std::max<int64_t>(0, lag));
                ++lag_items;
                if (lag > 0 && uint64_t(lag) > lag_max_us) lag_max_us = lag;
                Dispatch(p.payload);
                ++done;
            }
            const int64_t tnow{NowUs()};
            for (Core *c : cores) {
                if (!c->timers.empty() && *c->timers.begin() <= tnow) {
                    c->timers.erase(c->timers.begin(), c->timers.upper_bound(tnow));
                    Apply(*c, ss::TimerFired{});
                }
            }
        }
    }

    void Dispatch(Payload &payload) {
        std::visit(
            [&](auto &ev) {
                using T = std::decay_t<decltype(ev)>;
                if constexpr (std::is_same_v<T, EvWireIn>) {
                    Apply(*g_cores[ev.core], ss::WireMessage{ev.from, snowstorm::ByteSpan{ev.bytes}});
                } else if constexpr (std::is_same_v<T, EvAdmit>) {
                    Core &c{*g_cores[ev.core]};
                    for (const auto &[k, body] : ev.batch->items) {
                        if (Mix(k * 64 + c.index) % 1000000 < g_model.miss_ppm) {
                            ++c.c.missed;
                            continue;
                        }
                        Admit(c, k, body);
                    }
                } else if constexpr (std::is_same_v<T, EvFetchDone>) {
                    FetchDone(*g_cores[ev.core], ev);
                } else if constexpr (std::is_same_v<T, EvTip>) {
                    for (Core *c : cores) Tip(*c, ev);
                } else if constexpr (std::is_same_v<T, EvConnect>) {
                    Core &c{*g_cores[ev.core]};
                    if (ev.connect) {
                        ss::PeerConnected pc;
                        pc.peer = ev.peer;
                        pc.caps.protocol_version = ss::WIRE_VERSION_DIFFERENCES;
                        pc.caps.rtt = std::max<snowstorm::Time>(1, ev.rtt);
                        pc.caps.pollable = ev.pollable;
                        Apply(c, pc);
                    } else {
                        Apply(c, ss::PeerDisconnected{ev.peer});
                    }
                } else if constexpr (std::is_same_v<T, EvBatch>) {
                }
            },
            payload);
    }

public:
    void Admit(Core &c, uint64_t k, const Body &body) {
        if (c.Admitted(k) || g_store.Mined(k)) return;
        c.MarkAdmitted(k);
        ss::TxAdmitted ev;
        ev.entry.tx = body;
        ev.entry.incarnation = ++c.incarnation;
        ev.seq = ++c.seq;
        c.live.push_back({body, ev.entry.incarnation, k});
        ++c.c.admitted;
        Apply(c, ev);
    }

    void FetchDone(Core &c, const EvFetchDone &ev) {
        ss::BodyOutcome out;
        out.fetch_id = ev.fetch;
        std::optional<Store::Entry> entry;
        if (ev.context == c.context) entry = g_store.Find(ev.context, ev.id);
        if (entry) {
            ++c.c.fetch_found;
            out.status = ss::BodyStatus::admitted;
            out.binding = ss::BodyBinding::matched;
            out.body_tx_hash = entry->body->tx_hash();
            Apply(c, out);
            Admit(c, entry->k, entry->body);
        } else {
            ++c.c.fetch_not_found;
            out.status = ss::BodyStatus::not_found;
            out.binding = ss::BodyBinding::unbound;
            Apply(c, out);
        }
    }

    void Tip(Core &c, const EvTip &ev) {
        std::vector<Core::Live> kept;
        kept.reserve(c.live.size());
        ss::TipChanged changed;
        changed.context = ev.context;
        changed.key = ev.key;
        changed.kind = ss::TipChangeKind::connected;
        for (auto &l : c.live) {
            if (g_store.Mined(l.k)) continue;
            changed.surviving.push_back({l.body, l.incarnation});
            kept.push_back(std::move(l));
        }
        c.live = std::move(kept);
        c.context = ev.context;
        changed.seq = ++c.seq;
        ++c.c.tips;
        c.c.live = c.live.size();
        Apply(c, changed);
    }

    void Apply(Core &c, const ss::Event &ev) {
        const snowstorm::Time t{std::max<snowstorm::Time>(NowUs(), c.last)};
        c.last = t;
        const auto started{Clock::now()};
        ss::Actions actions{c.node->apply(ev, t)};
        const uint64_t us = std::chrono::duration_cast<std::chrono::microseconds>(
                                Clock::now() - started)
                                .count();
        const size_t kind{std::min(ev.index(), EVENT_KINDS - 1)};
        ++c.c.calls[kind];
        c.c.call_us[kind] += us;
        if (us > c.c.max_apply_us) c.c.max_apply_us = us;
        const auto err{c.node->last_error()};
        if (err != ss::ApiError::ok) ++c.c.errors[std::min<size_t>(size_t(err), 15)];
        for (auto &a : actions) Handle(c, a, t);
    }

    void Handle(Core &c, ss::Action &action, snowstorm::Time t) {
        std::visit(
            [&](auto &a) {
                using T = std::decay_t<decltype(a)>;
                if constexpr (std::is_same_v<T, ss::Send>) {
                    Route(c, a, t);
                } else if constexpr (std::is_same_v<T, ss::FetchBody>) {
                    ++c.c.fetches;
                    Local(t + 2 * RttHalf(c, a.peer),
                          EvFetchDone{c.index, a.fetch_id, a.short_id, c.context});
                } else if constexpr (std::is_same_v<T, ss::Frozen>) {
                    ++c.c.frozen_batches;
                    c.c.frozen_entries += a.batch.size();
                    c.c.epoch = a.epoch;
                    for (const auto &e : a.batch) {
                        if (!e.tx) ++c.c.frozen_absent;
                    }
                } else if constexpr (std::is_same_v<T, ss::ScheduleTimer>) {
                    if (c.timers.size() < 64) {
                        c.timers.insert(a.at);
                    } else if (a.at < *c.timers.rbegin()) {
                        c.timers.erase(std::prev(c.timers.end()));
                        c.timers.insert(a.at);
                    }
                } else if constexpr (std::is_same_v<T, ss::PeerMisbehaved>) {
                    ++c.c.misbehaved[std::min<size_t>(size_t(a.reason), 15)];
                } else if constexpr (std::is_same_v<T, ss::ProtocolAnomaly>) {
                    ++c.c.anomalies;
                } else if constexpr (std::is_same_v<T, ss::CutReport>) {
                    ++c.c.cuts;
                } else {
                    ++c.c.evictable;
                }
            },
            action);
    }

    int64_t RttHalf(const Core &c, snowstorm::PeerId peer) const {
        if (peer >= LOT_BASE) return g_model.lat[peer - LOT_BASE];
        if (peer >= IN_BASE) {
            const int from{int((peer - IN_BASE) / 64)};
            return g_model.Between(from, int((peer - IN_BASE) % 64));
        }
        return g_model.Between(c.index, int(peer - OUT_BASE));
    }

    void Route(Core &c, ss::Send &send, snowstorm::Time t) {
        ++c.c.sends;
        c.c.send_bytes += send.bytes.size();
        int64_t delay{RttHalf(c, send.peer)};
        // A reply: match, reply, diff, abstain or repair reply.
        if (send.bytes.size() >= 2 && send.bytes[1] != 0 && send.bytes[1] != 5) {
            const uint64_t r{m_rng.Next() % 1000000};
            if (r < g_model.drop_ppm) {
                ++c.c.dropped;
                return;
            }
            if (r < g_model.drop_ppm + g_model.late_ppm) {
                ++c.c.late;
                delay += g_model.late_us;
            }
        }
        if (send.peer >= LOT_BASE) {
            ++c.c.to_node;
            CSerializedNetMsg msg;
            msg.m_type = std::string{node::SNOWSTORM_MSG_CORE};
            msg.data = std::move(send.bytes);
            PostToNode(int(send.peer - LOT_BASE), t + delay, std::move(msg));
            return;
        }
        int to_core;
        snowstorm::PeerId as;
        if (send.peer >= IN_BASE) {
            // A reply to a poll core `from` sent to our identity j: it arrives
            // on that core's outbound link to j.
            to_core = int((send.peer - IN_BASE) / 64);
            as = OutPeer(int((send.peer - IN_BASE) % 64));
        } else {
            const int j{int(send.peer - OUT_BASE)};
            to_core = g_model.HostOf(j);
            as = InPeer(c.index, j);
        }
        EvWireIn in{to_core, as, std::move(send.bytes)};
        if (g_model.WorkerOf(to_core) == m_index) {
            Local(t + delay, std::move(in));
        } else {
            g_workers[g_model.WorkerOf(to_core)]->Post(t + delay, std::move(in));
        }
    }

private:
    const int m_index;
    Rng m_rng;
    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::vector<Pending> m_inbox;
    std::atomic<uint64_t> m_order{0};
    std::priority_queue<Pending, std::vector<Pending>, std::greater<>> m_heap;
    std::thread m_thread;
};

void PostAll(Payload p) {
    for (auto &w : g_workers) w->Post(NowUs(), p);
}

// ---------------------------------------------------------------------------
// The node's links to the peers: the node dialed each.

struct NodeLinkCounters {
    std::atomic<uint64_t> frames_in{0}, bytes_in{0}, frames_out{0}, bytes_out{0},
        getbody_entries{0}, bodies_served{0}, bodies_not_found{0}, pings{0}, disconnects{0};
    std::mutex types_mutex;
    std::map<std::string, uint64_t> types;
};
NodeLinkCounters g_link_counters;

struct NodeLink {
    Link link;
    bool verack{false}, announced{false}, open{false};
};

std::mutex g_accepted_mutex;
std::vector<std::pair<int, std::unique_ptr<Sock>>> g_accepted;
std::atomic<int> g_connected{0};
std::mutex g_stdout_mutex;
int32_t g_height{0};

void Say(const std::string &line) {
    std::lock_guard lock{g_stdout_mutex};
    std::cout << line << std::endl;
}

void NodeLinkThread() {
    RegisterThread("node_links");
    const int n{g_model.peers};
    std::vector<NodeLink> links(n);
    std::priority_queue<Outgoing, std::vector<Outgoing>, std::greater<>> heap;
    std::vector<Outgoing> taken;
    while (!g_stop) {
        {
            std::lock_guard lock{g_accepted_mutex};
            for (auto &[j, sock] : g_accepted) {
                NodeLink &l{links[j]};
                l = NodeLink{};
                l.link.sock = std::move(sock);
                l.link.rx = std::make_unique<P2PV2TransportDeserializer>(Cfg(), NodeId(j));
                l.open = true;
                Queue(l.link, VersionMessage(NODE_NETWORK, g_height,
                                             "/snowstorm-peers:0.1/peer-" + std::to_string(j)));
            }
            g_accepted.clear();
        }
        {
            std::lock_guard lock{g_out_mutex};
            taken.swap(g_out);
        }
        for (auto &o : taken) heap.push(std::move(o));
        taken.clear();
        const int64_t now{NowUs()};
        while (!heap.empty() && heap.top().due <= now) {
            Outgoing o{std::move(const_cast<Outgoing &>(heap.top()))};
            heap.pop();
            NodeLink &l{links[o.identity]};
            if (!l.open) continue;
            ++g_link_counters.frames_out;
            g_link_counters.bytes_out += o.msg.data.size();
            Queue(l.link, std::move(o.msg));
        }
        Sock::EventsPerSock events;
        bool buffered{false};
        std::shared_ptr<Sock> any;
        for (auto &l : links) {
            if (!l.open) continue;
            any = l.link.sock;
            buffered |= l.link.sock->HasBufferedRecv();
            Sock::Event wanted = Sock::RECV | l.link.sock->PendingEvents();
            if (l.link.Unsent()) wanted |= Sock::SEND;
            events.emplace(l.link.sock, Sock::Events{wanted});
        }
        int64_t wait_ms{2};
        if (!heap.empty()) wait_ms = std::clamp<int64_t>((heap.top().due - NowUs()) / 1000, 0, 2);
        if (buffered) wait_ms = 0;
        if (any) {
            (void)any->WaitMany(std::chrono::milliseconds{wait_ms}, events);
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds{2});
        }
        for (int j = 0; j < n; ++j) {
            NodeLink &l{links[j]};
            if (!l.open) continue;
            const int core{g_model.HostOf(j)};
            Pump(l.link, [&](CNetMessage &m) {
                const int64_t at{NowUs()};
                const int64_t lat{g_model.lat[j]};
                if (m.m_type == NetMsgType::VERSION) {
                    Queue(l.link, NetMsg::Make(NetMsgType::VERACK));
                } else if (m.m_type == NetMsgType::VERACK) {
                    l.verack = true;
                    // As net_processing offers the feature, and the test
                    // framework's SnowstormPeer: sendinvshort, then ssstate.
                    Queue(l.link, NetMsg::Make(NetMsgType::SENDINVSHORT,
                                               txrelay::SENDINVSHORT_VERSION,
                                               uint64_t(txrelay::TXRELAY_SNOWSTORM |
                                                        txrelay::TXRELAY_SNOWSTORM_DIFFERENCES)));
                    Queue(l.link, NetMsg::Make(std::string{node::SNOWSTORM_MSG_STATE},
                                               uint8_t(node::SNOWSTORM_STATE_READY |
                                                       node::SNOWSTORM_STATE_EXCLUSIVE)));
                } else if (m.m_type == NetMsgType::PING) {
                    uint64_t nonce;
                    m.m_recv >> nonce;
                    ++g_link_counters.pings;
                    PostToNode(j, at + 2 * lat, NetMsg::Make(NetMsgType::PONG, nonce));
                } else if (m.m_type == node::SNOWSTORM_MSG_STATE) {
                    uint8_t flags{0};
                    if (m.m_recv.size() == 1) m.m_recv >> flags;
                    if ((flags & node::SNOWSTORM_STATE_READY) && !l.announced) {
                        l.announced = true;
                        g_workers[g_model.WorkerOf(core)]->Post(
                            at, EvConnect{core, LotusPeer(j), 2 * lat, true, true});
                        ++g_connected;
                        Say("CONNECTED " + std::to_string(j));
                    }
                } else if (m.m_type == node::SNOWSTORM_MSG_CORE) {
                    ++g_link_counters.frames_in;
                    g_link_counters.bytes_in += m.m_recv.size();
                    const auto *data{reinterpret_cast<const uint8_t *>(m.m_recv.data())};
                    g_workers[g_model.WorkerOf(core)]->Post(
                        at + lat, EvWireIn{core, LotusPeer(j),
                                           std::vector<uint8_t>(data, data + m.m_recv.size())});
                } else if (m.m_type == node::SNOWSTORM_MSG_GETBODY) {
                    auto request{node::snowstorm_net::DecodeBodyRequest(m.m_recv)};
                    if (!request) return;
                    snowstorm::TipContext ctx;
                    std::memcpy(ctx.data(), request->context.begin(), 32);
                    for (const auto &e : request->entries) {
                        ++g_link_counters.getbody_entries;
                        auto found{g_store.Find(ctx, e.short_id)};
                        CSerializedNetMsg msg;
                        msg.m_type = std::string{node::SNOWSTORM_MSG_BODY};
                        if (found) {
                            ++g_link_counters.bodies_served;
                            msg.data = node::snowstorm_net::EncodeBodyFound(e.fetch_id,
                                                                            *found->body->tx());
                        } else {
                            ++g_link_counters.bodies_not_found;
                            msg.data = node::snowstorm_net::EncodeBodyNotFound(e.fetch_id);
                        }
                        PostToNode(j, at + 2 * lat, std::move(msg));
                    }
                } else {
                    std::lock_guard lock{g_link_counters.types_mutex};
                    ++g_link_counters.types[m.m_type];
                }
            });
            if (l.link.closed) {
                l.open = false;
                ++g_link_counters.disconnects;
                Say("DISCONNECTED " + std::to_string(j));
                if (l.announced) {
                    g_workers[g_model.WorkerOf(core)]->Post(
                        NowUs(), EvConnect{core, LotusPeer(j), 0, true, false});
                    --g_connected;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Feed: offers the load to the node as an ordinary inbound peer would, and
// the same bodies to the synthetic peers.

struct FeedState {
    std::atomic<bool> start{false}, done{false};
    std::atomic<uint64_t> sent{0}, shortfall_ticks{0};
    std::mutex mutex;
    std::vector<uint64_t> per_second;
    double started_at{0};
};
FeedState g_feed;

/** Rate schedule: "R" or "R1:S1,R2:S2,..." (tx/s for seconds). */
struct Schedule {
    std::vector<std::pair<double, double>> parts;
    double Seconds() const {
        double s{0};
        for (const auto &p : parts) s += p.second;
        return s;
    }
    uint64_t DueAt(double t) const {
        double due{0}, at{0};
        for (const auto &[rate, secs] : parts) {
            const double here{std::min(secs, std::max(0.0, t - at))};
            due += here * rate;
            at += secs;
            if (t < at) break;
        }
        return uint64_t(due);
    }
    uint64_t Total() const { return DueAt(Seconds()); }
};

void InsertIntoStore(const std::vector<std::pair<uint64_t, Body>> &items) {
    std::unique_lock lock{g_store.mutex};
    for (const auto &[k, body] : items) {
        const auto id{snowstorm::short_id(g_store.key, body->tx_hash())};
        if (!g_store.by_short.emplace(id, Store::Entry{k, body}).second) ++g_store.collisions;
        g_store.by_txid.emplace(body->txid(), std::make_pair(k, id));
    }
}

void FeedThread(Source &gen, std::vector<Link> &links, Schedule schedule) {
    RegisterThread("feed");
    const size_t conns{links.size()};
    auto ping = [&](Link &l) {
        Pump(l, [&](CNetMessage &m) {
            if (m.m_type == NetMsgType::PING) {
                uint64_t nonce;
                m.m_recv >> nonce;
                Queue(l, NetMsg::Make(NetMsgType::PONG, nonce));
            }
        });
        if (l.closed) throw std::runtime_error("the node closed a feed link");
    };
    while (!g_feed.start && !g_stop) {
        for (auto &l : links) ping(l);
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    const int64_t start{NowUs()};
    g_feed.started_at = start / 1e6;
    const double seconds{schedule.Seconds()};
    uint64_t sent{0};
    uint64_t chunk_index{0};
    std::unique_ptr<Chunk> chunk;
    size_t pos{0};
    bool exhausted{false};
    while (!exhausted && !g_stop) {
        const int64_t now{NowUs()};
        const double elapsed{(now - start) / 1e6};
        if (elapsed >= seconds) break;
        const uint64_t due{schedule.DueAt(elapsed)};
        auto batch{std::make_shared<Batch>()};
        batch->at = now;
        while (sent < due) {
            Link &l{links[sent % conns]};
            if (l.Unsent() > (8u << 20)) {
                ++g_feed.shortfall_ticks;
                break;
            }
            if (!chunk || pos == chunk->items.size()) {
                chunk = gen.Take(chunk_index++);
                pos = 0;
                if (!chunk) {
                    exhausted = true;
                    break;
                }
            }
            Item &item{chunk->items[pos++]};
            CSerializedNetMsg msg;
            msg.m_type = NetMsgType::TX;
            msg.data = std::move(item.bytes);
            Queue(l, std::move(msg));
            batch->items.emplace_back(item.k, std::move(item.body));
            ++sent;
        }
        if (!batch->items.empty()) {
            InsertIntoStore(batch->items);
            const size_t second{size_t(elapsed)};
            {
                std::lock_guard lock{g_feed.mutex};
                if (g_feed.per_second.size() <= second) g_feed.per_second.resize(second + 1);
                g_feed.per_second[second] += batch->items.size();
            }
            g_feed.sent = sent;
            PostAll(EvBatch{std::shared_ptr<const Batch>(std::move(batch))});
        }
        for (auto &l : links) ping(l);
        std::this_thread::sleep_for(std::chrono::microseconds{200});
    }
    // Drain what is queued, still answering pings.
    const int64_t drain_by{NowUs() + 60000000};
    while (NowUs() < drain_by && !g_stop) {
        bool pending{false};
        for (auto &l : links) {
            ping(l);
            pending |= l.Unsent() > 0;
        }
        if (!pending) break;
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    g_feed.done = true;
    Say("FEED_DONE " + std::to_string(sent));
    while (!g_stop) {
        for (auto &l : links) ping(l);
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
}

// ---------------------------------------------------------------------------
// Tips: the block comes from the node over P2P.

struct TipRequest {
    BlockHash hash;
    int height;
};
std::mutex g_tip_mutex;
std::deque<TipRequest> g_tip_requests;

struct TipRecord {
    std::string hash;
    int height;
    double at;
    uint64_t block_txs, removed, unknown, live_after;
    double fetch_ms, process_ms;
};
std::mutex g_tip_records_mutex;
std::vector<TipRecord> g_tip_records;

void ApplyTip(const BlockHash &hash, int height, const CBlock *block, TipRecord &rec) {
    const auto keys{node::snowstorm_policy::DeriveTipKeys(hash, height)};
    const snowstorm::ShortIdKey key{keys.k0, keys.k1};
    {
        std::unique_lock lock{g_store.mutex};
        if (block) {
            for (size_t i = 1; i < block->vtx.size(); ++i) {
                snowstorm::TxId txid;
                std::memcpy(txid.data(), block->vtx[i]->GetId().begin(), 32);
                auto it{g_store.by_txid.find(txid)};
                if (it == g_store.by_txid.end()) {
                    ++rec.unknown;
                    continue;
                }
                g_store.mined[it->second.first] = 1;
                g_store.by_short.erase(it->second.second);
                g_store.by_txid.erase(it);
                ++rec.removed;
            }
        }
        std::unordered_map<snowstorm::ShortId, Store::Entry> by_short;
        by_short.reserve(g_store.by_short.size());
        for (auto &[old, entry] : g_store.by_short) {
            const auto id{snowstorm::short_id(key, entry.body->tx_hash())};
            g_store.by_txid[entry.body->txid()].second = id;
            if (!by_short.emplace(id, std::move(entry)).second) ++g_store.collisions;
        }
        g_store.by_short = std::move(by_short);
        g_store.context = keys.context;
        g_store.key = key;
        rec.live_after = g_store.by_short.size();
    }
    PostAll(EvTip{keys.context, key});
}

void TipThread(Link &link) {
    RegisterThread("tips");
    std::optional<TipRequest> want;
    int64_t asked_at{0};
    std::shared_ptr<CBlock> got;
    while (!g_stop) {
        if (!want) {
            std::unique_lock lock{g_tip_mutex};
            if (!g_tip_requests.empty()) {
                want = g_tip_requests.front();
                g_tip_requests.pop_front();
                asked_at = NowUs();
                Queue(link, NetMsg::Make(NetMsgType::GETDATA,
                                         std::vector<CInv>{CInv(MSG_BLOCK, want->hash)}));
            }
        }
        Pump(link, [&](CNetMessage &m) {
            if (m.m_type == NetMsgType::PING) {
                uint64_t nonce;
                m.m_recv >> nonce;
                Queue(link, NetMsg::Make(NetMsgType::PONG, nonce));
            } else if (m.m_type == NetMsgType::BLOCK) {
                auto block{std::make_shared<CBlock>()};
                m.m_recv >> *block;
                if (want && block->GetHash() == want->hash) got = block;
            }
        });
        if (link.closed) throw std::runtime_error("the node closed the block link");
        if (want && got) {
            TipRecord rec{want->hash.GetHex(), want->height, NowUs() / 1e6, got->vtx.size() - 1,
                          0, 0, 0, (NowUs() - asked_at) / 1e3, 0};
            const int64_t t{NowUs()};
            ApplyTip(want->hash, want->height, got.get(), rec);
            rec.process_ms = (NowUs() - t) / 1e3;
            {
                std::lock_guard lock{g_tip_records_mutex};
                g_tip_records.push_back(rec);
            }
            Say("TIP " + want->hash.GetHex());
            want.reset();
            got.reset();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
}

// ---------------------------------------------------------------------------
// Statistics

struct SampleRow {
    double t;
    uint64_t sent;
    double process_cpu;
    uint64_t rss;
    std::map<std::string, double> cpu;
    uint64_t frozen_entries, admitted, live, store;
    double apply_s;
};
std::mutex g_rows_mutex;
std::vector<SampleRow> g_rows;

uint64_t Sum(std::atomic<uint64_t> CoreCounters::*field) {
    uint64_t s{0};
    for (auto &c : g_cores) s += (c->c.*field).load();
    return s;
}

double ApplySeconds() {
    uint64_t us{0};
    for (auto &c : g_cores) {
        for (size_t i = 0; i < EVENT_KINDS; ++i) us += c->c.call_us[i];
    }
    return us / 1e6;
}

void SamplerThread() {
    while (!g_stop) {
        SampleRow r;
        r.t = NowUs() / 1e6;
        r.sent = g_feed.sent;
        r.process_cpu = ProcessCpu();
        r.rss = ProcessRss();
        r.cpu = CpuByRole();
        r.frozen_entries = Sum(&CoreCounters::frozen_entries);
        r.admitted = Sum(&CoreCounters::admitted);
        r.live = 0;
        for (auto &c : g_cores) r.live += c->c.live;
        {
            std::shared_lock lock{g_store.mutex};
            r.store = g_store.by_short.size();
        }
        r.apply_s = ApplySeconds();
        {
            std::lock_guard lock{g_rows_mutex};
            g_rows.push_back(r);
        }
        std::this_thread::sleep_for(std::chrono::seconds{1});
    }
}

UniValue Stats(Source &gen) {
    UniValue out(UniValue::VOBJ);
    UniValue model(UniValue::VOBJ);
    model.pushKV("peers", g_model.peers);
    model.pushKV("cores", g_model.cores);
    model.pushKV("independent_views", g_model.cores == g_model.peers);
    model.pushKV("workers", g_model.workers);
    model.pushKV("prop_us", strprintf("uniform [%d, %d] per (peer, 1 feed tick batch)",
                                      g_model.prop_min, g_model.prop_max));
    model.pushKV("miss_ppm", g_model.miss_ppm);
    model.pushKV("lat_us", strprintf("uniform [%d, %d] per identity, one way", g_model.lat_min,
                                     g_model.lat_max));
    model.pushKV("drop_ppm", g_model.drop_ppm);
    model.pushKV("late_ppm", g_model.late_ppm);
    model.pushKV("late_us", g_model.late_us);
    model.pushKV("max_set", g_model.max_set);
    model.pushKV("idle_poll_us", g_model.idle_poll_us);
    UniValue lat(UniValue::VARR);
    for (auto l : g_model.lat) lat.push_back(l);
    model.pushKV("lat", lat);
    out.pushKV("model", model);
    UniValue feed(UniValue::VOBJ);
    feed.pushKV("sent", g_feed.sent.load());
    feed.pushKV("done", g_feed.done.load());
    feed.pushKV("started_at", g_feed.started_at);
    feed.pushKV("shortfall_ticks", g_feed.shortfall_ticks.load());
    feed.pushKV("generator_total", gen.total());
    UniValue per(UniValue::VARR);
    {
        std::lock_guard lock{g_feed.mutex};
        for (auto c : g_feed.per_second) per.push_back(c);
    }
    feed.pushKV("per_second", per);
    out.pushKV("feed", feed);
    UniValue cpu(UniValue::VOBJ);
    for (const auto &[role, s] : CpuByRole()) cpu.pushKV(role, s);
    cpu.pushKV("process", ProcessCpu());
    cpu.pushKV("core_apply_wall_s", ApplySeconds());
    out.pushKV("cpu_s", cpu);
    out.pushKV("rss_bytes", ProcessRss());
    UniValue cores(UniValue::VARR);
    UniValue totals(UniValue::VOBJ);
    std::array<uint64_t, EVENT_KINDS> calls{}, call_us{};
    std::array<uint64_t, 16> errors{}, misb{};
    for (auto &cp : g_cores) {
        auto &c{cp->c};
        UniValue r(UniValue::VOBJ);
        r.pushKV("core", cp->index);
        r.pushKV("epoch", c.epoch.load());
        r.pushKV("frozen_batches", c.frozen_batches.load());
        r.pushKV("frozen_entries", c.frozen_entries.load());
        r.pushKV("frozen_absent", c.frozen_absent.load());
        r.pushKV("admitted", c.admitted.load());
        r.pushKV("missed", c.missed.load());
        r.pushKV("fetches", c.fetches.load());
        r.pushKV("fetch_found", c.fetch_found.load());
        r.pushKV("fetch_not_found", c.fetch_not_found.load());
        r.pushKV("sends", c.sends.load());
        r.pushKV("send_bytes", c.send_bytes.load());
        r.pushKV("to_node", c.to_node.load());
        r.pushKV("dropped", c.dropped.load());
        r.pushKV("late", c.late.load());
        r.pushKV("anomalies", c.anomalies.load());
        r.pushKV("tips", c.tips.load());
        r.pushKV("live_at_last_tip", c.live.load());
        r.pushKV("max_apply_us", c.max_apply_us.load());
        uint64_t us{0};
        for (size_t i = 0; i < EVENT_KINDS; ++i) {
            calls[i] += c.calls[i];
            call_us[i] += c.call_us[i];
            us += c.call_us[i];
        }
        r.pushKV("apply_us", us);
        for (size_t i = 0; i < 16; ++i) {
            errors[i] += c.errors[i];
            misb[i] += c.misbehaved[i];
        }
        cores.push_back(r);
    }
    UniValue apply(UniValue::VOBJ);
    for (size_t i = 0; i < EVENT_KINDS; ++i) {
        UniValue a(UniValue::VOBJ);
        a.pushKV("calls", calls[i]);
        a.pushKV("total_us", call_us[i]);
        apply.pushKV(EVENT_NAMES[i], a);
    }
    totals.pushKV("apply", apply);
    UniValue err(UniValue::VOBJ), mis(UniValue::VOBJ);
    for (size_t i = 0; i < 16; ++i) {
        if (errors[i]) err.pushKV(std::to_string(i), errors[i]);
        if (misb[i]) mis.pushKV(std::to_string(i), misb[i]);
    }
    totals.pushKV("api_errors_by_code", err);
    totals.pushKV("misbehaved_by_reason", mis);
    out.pushKV("core_totals", totals);
    out.pushKV("cores", cores);
    UniValue workers(UniValue::VARR);
    for (auto &w : g_workers) {
        UniValue r(UniValue::VOBJ);
        r.pushKV("lag_max_us", w->lag_max_us.load());
        r.pushKV("lag_mean_us", w->lag_items ? double(w->lag_sum_us) / w->lag_items : 0.0);
        r.pushKV("items", w->lag_items.load());
        r.pushKV("heap_high", w->heap_high.load());
        workers.push_back(r);
    }
    out.pushKV("workers", workers);
    UniValue links(UniValue::VOBJ);
    links.pushKV("connected", g_connected.load());
    links.pushKV("frames_in", g_link_counters.frames_in.load());
    links.pushKV("bytes_in", g_link_counters.bytes_in.load());
    links.pushKV("frames_out", g_link_counters.frames_out.load());
    links.pushKV("bytes_out", g_link_counters.bytes_out.load());
    links.pushKV("getbody_entries", g_link_counters.getbody_entries.load());
    links.pushKV("bodies_served", g_link_counters.bodies_served.load());
    links.pushKV("bodies_not_found", g_link_counters.bodies_not_found.load());
    links.pushKV("pings", g_link_counters.pings.load());
    links.pushKV("disconnects", g_link_counters.disconnects.load());
    UniValue types(UniValue::VOBJ);
    {
        std::lock_guard lock{g_link_counters.types_mutex};
        for (const auto &[t, c] : g_link_counters.types) types.pushKV(t, c);
    }
    links.pushKV("other_messages", types);
    out.pushKV("node_links", links);
    out.pushKV("store_collisions", g_store.collisions.load());
    UniValue tips(UniValue::VARR);
    {
        std::lock_guard lock{g_tip_records_mutex};
        for (const auto &t : g_tip_records) {
            UniValue r(UniValue::VOBJ);
            r.pushKV("hash", t.hash);
            r.pushKV("height", t.height);
            r.pushKV("at", t.at);
            r.pushKV("block_txs", t.block_txs);
            r.pushKV("removed", t.removed);
            r.pushKV("unknown", t.unknown);
            r.pushKV("live_after", t.live_after);
            r.pushKV("fetch_ms", t.fetch_ms);
            r.pushKV("process_ms", t.process_ms);
            tips.push_back(r);
        }
    }
    out.pushKV("tips", tips);
    UniValue rows(UniValue::VARR);
    {
        std::lock_guard lock{g_rows_mutex};
        for (const auto &r : g_rows) {
            UniValue row(UniValue::VOBJ);
            row.pushKV("t", r.t);
            row.pushKV("sent", r.sent);
            row.pushKV("process_cpu", r.process_cpu);
            row.pushKV("rss", r.rss);
            UniValue c(UniValue::VOBJ);
            for (const auto &[role, s] : r.cpu) c.pushKV(role, s);
            row.pushKV("cpu", c);
            row.pushKV("frozen_entries", r.frozen_entries);
            row.pushKV("admitted", r.admitted);
            row.pushKV("live_at_last_tip", r.live);
            row.pushKV("store", r.store);
            row.pushKV("apply_s", r.apply_s);
            rows.push_back(row);
        }
    }
    out.pushKV("series", rows);
    return out;
}

int Run(int argc, char **argv) {
    Options opt;
    for (int i = 2; i < argc; ++i) {
        const std::string a{argv[i]};
        const auto eq{a.find('=')};
        if (eq == std::string::npos) throw std::runtime_error("expected key=value: " + a);
        opt.kv[a.substr(0, eq)] = a.substr(eq + 1);
    }
    Model &m{g_model};
    m.peers = int(opt.Int("peers", 37));
    m.cores = int(opt.Int("cores", m.peers));
    m.workers = int(opt.Int("workers", 12));
    m.prop_min = opt.Int("prop_min_ms", 20) * 1000;
    m.prop_max = opt.Int("prop_max_ms", 200) * 1000;
    m.miss_ppm = opt.Int("miss_ppm", 5000);
    m.lat_min = opt.Int("lat_min_ms", 5) * 1000;
    m.lat_max = opt.Int("lat_max_ms", 40) * 1000;
    m.drop_ppm = opt.Int("drop_ppm", 10000);
    m.late_ppm = opt.Int("late_ppm", 20000);
    m.late_us = opt.Int("late_ms", 1000) * 1000;
    m.seed = opt.Int("seed", 1);
    m.max_set = opt.Int("maxset", 65536);
    m.idle_poll_us = opt.Int("idle_poll_ms", 1000) * 1000;
    if (m.peers < 1 || m.peers > 63 || m.cores < 1 || m.cores > m.peers || m.workers < 1) {
        throw std::runtime_error("bad peers/cores/workers");
    }
    m.workers = std::min(m.workers, m.cores);
    Rng lat_rng{Mix(m.seed ^ 0x1a7)};
    for (int j = 0; j < m.peers; ++j) m.lat.push_back(lat_rng.Range(m.lat_min, m.lat_max));

    const std::string host{opt.Str("host", "127.0.0.1")};
    const uint16_t node_port = opt.Int("node_port", 0);
    const size_t feed_conns = opt.Int("feed_conns", 4);
    const int64_t fee{opt.Int("fee", 2000)};
    const unsigned gen_threads = opt.Int("gen_threads", 2);
    const BlockHash tip{uint256S(opt.Str("tip"))};
    g_height = int32_t(opt.Int("height", 0));
    const std::string stats_path{opt.Str("stats")};
    Schedule schedule;
    {
        const std::string rates{opt.Str("rates", "100000:300")};
        for (const auto &part : util::SplitString(rates, ',')) {
            const auto colon{part.find(':')};
            if (colon == std::string::npos) throw std::runtime_error("rates: R:S,...");
            schedule.parts.emplace_back(std::stod(part.substr(0, colon)),
                                        std::stod(part.substr(colon + 1)));
        }
    }
    const uint64_t total{schedule.Total() + 1000};

    // The load: a prebuilt stream (stream=), or OP_TRUE chains over coins=.
    std::unique_ptr<Source> source;
    const size_t ahead{size_t(opt.Int("gen_ahead_chunks", 400))};
    if (opt.kv.count("stream")) {
        source = std::make_unique<StreamSource>(opt.Str("stream"), total, ahead);
        std::cerr << "stream " << opt.Str("stream") << ", up to " << total << " transactions\n";
    } else {
        auto coins{ReadCoins(opt.Str("coins"))};
        const size_t usable{coins.size() - coins.size() % (CHUNK * gen_threads)};
        coins.resize(usable);
        if (coins.empty()) throw std::runtime_error("too few coins");
        if (usable % feed_conns) throw std::runtime_error("coins must be a multiple of feed_conns");
        std::cerr << "coins " << usable << ", transactions " << total
                  << ", each coin spent up to " << (total + usable - 1) / usable << " times\n";
        source = std::make_unique<Generator>(std::move(coins), fee, gen_threads, total, ahead);
    }
    Source &gen{*source};
    for (const auto &[k, v] : opt.kv) {
        if (!opt.used.count(k)) throw std::runtime_error("unknown option " + k);
    }

    // The store and the cores.
    g_store.mined = std::make_unique<std::atomic<uint8_t>[]>(total);
    const auto keys0{node::snowstorm_policy::DeriveTipKeys(tip, g_height)};
    g_store.context = keys0.context;
    g_store.key = {keys0.k0, keys0.k1};
    for (int c = 0; c < m.cores; ++c) {
        auto core{std::make_unique<Core>()};
        core->index = c;
        ss::Config config;
        config.max_set_size = m.max_set;
        config.commitment = node::MakeSnowstormCommitment();
        config.rng_seed = Mix(m.seed * 7919 + c);
        config.auto_cut = true;
        config.idle_poll_interval = m.idle_poll_us;
        config.min_cut_interval = 0;
        core->node = std::make_unique<ss::SnowstormNode>(std::move(config));
        core->admitted_bits.assign((total + 63) / 64, 0);
        for (int j = 0; j < m.peers; ++j) {
            if (m.HostOf(j) == c) core->identities.push_back(j);
        }
        g_cores.push_back(std::move(core));
    }
    for (int w = 0; w < m.workers; ++w) g_workers.push_back(new Worker(w));
    for (auto &c : g_cores) g_workers[m.WorkerOf(c->index)]->cores.push_back(c.get());
    // In-process links, then the tip the node is on.
    for (auto &cp : g_cores) {
        Core &c{*cp};
        Worker &w{*g_workers[m.WorkerOf(c.index)]};
        for (int j = 0; j < m.peers; ++j) {
            if (m.HostOf(j) == c.index) continue;
            ss::PeerConnected pc;
            pc.peer = OutPeer(j);
            pc.caps = {ss::WIRE_VERSION_DIFFERENCES, 2 * m.Between(c.index, j), true};
            w.Apply(c, pc);
        }
        for (int from = 0; from < m.cores; ++from) {
            if (from == c.index) continue;
            for (int j : c.identities) {
                ss::PeerConnected pc;
                pc.peer = InPeer(from, j);
                pc.caps = {ss::WIRE_VERSION_DIFFERENCES, 2 * m.Between(from, j), false};
                w.Apply(c, pc);
            }
        }
        w.Tip(c, EvTip{keys0.context, {keys0.k0, keys0.k1}});
    }
    for (auto &w : g_workers) w->Start();

    // Listeners: the node dials each.
    asio::io_context ioc;
    std::vector<std::unique_ptr<tcp::acceptor>> acceptors;
    std::string ports;
    for (int j = 0; j < m.peers; ++j) {
        acceptors.push_back(std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0)));
        ports += (j ? "," : "") + std::to_string(acceptors.back()->local_endpoint().port());
    }
    std::vector<std::thread> accept_threads;
    for (int j = 0; j < m.peers; ++j) {
        accept_threads.emplace_back([&, j] {
            while (!g_stop) {
                try {
                    auto sock{AcceptP2PWebSocket(*acceptors[j])};
                    std::lock_guard lock{g_accepted_mutex};
                    g_accepted.emplace_back(j, std::move(sock));
                } catch (const std::exception &e) {
                    if (g_stop) return;
                    std::cerr << "accept " << j << ": " << e.what() << "\n";
                    std::this_thread::sleep_for(std::chrono::milliseconds{100});
                }
            }
        });
    }
    std::thread link_thread{NodeLinkThread};
    Say("LISTEN " + ports);

    // Feed and block links: inbound peers of the node.
    if (!StartP2PWebSocketDialer({}, {}, P2P_WS_PROTOCOL_V2)) {
        throw std::runtime_error("dialer start failed");
    }
    CThreadInterrupt interrupt;
    std::vector<Link> feed_links;
    for (size_t i = 0; i <= feed_conns; ++i) {
        feed_links.push_back(Dial(host, node_port, interrupt, NodeId(1000 + i)));
        Queue(feed_links.back(),
              VersionMessage(NODE_NONE, g_height, "/snowstorm-peers-feed:0.1/"));
    }
    {
        std::vector<bool> ready(feed_links.size());
        const auto by{Clock::now() + std::chrono::seconds{30}};
        while (true) {
            bool all{true};
            for (size_t i = 0; i < feed_links.size(); ++i) {
                Pump(feed_links[i], [&](CNetMessage &msg) {
                    if (msg.m_type == NetMsgType::VERSION) {
                        Queue(feed_links[i], NetMsg::Make(NetMsgType::VERACK));
                    }
                    if (msg.m_type == NetMsgType::VERACK) ready[i] = true;
                    if (msg.m_type == NetMsgType::PING) {
                        uint64_t nonce;
                        msg.m_recv >> nonce;
                        Queue(feed_links[i], NetMsg::Make(NetMsgType::PONG, nonce));
                    }
                });
                all &= ready[i];
            }
            if (all) break;
            if (Clock::now() > by) throw std::runtime_error("no verack on a feed link");
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        }
    }
    Link block_link{std::move(feed_links.back())};
    feed_links.pop_back();
    std::thread tip_thread{[&] {
        try {
            TipThread(block_link);
        } catch (const std::exception &e) {
            std::cerr << "tips: " << e.what() << "\n";
            Say("ERROR tips " + std::string(e.what()));
        }
    }};
    std::thread feed_thread{[&] {
        try {
            FeedThread(gen, feed_links, schedule);
        } catch (const std::exception &e) {
            std::cerr << "feed: " << e.what() << "\n";
            Say("ERROR feed " + std::string(e.what()));
        }
    }};
    std::thread sampler{SamplerThread};
    Say("FEED_READY");

    auto write_stats = [&](const std::string &path) {
        std::ofstream(path) << Stats(gen).write(1) << "\n";
    };
    std::string line;
    while (std::getline(std::cin, line)) {
        const auto words{util::SplitString(line, ' ')};
        if (words.empty() || words[0].empty()) continue;
        if (words[0] == "start") {
            g_feed.start = true;
        } else if (words[0] == "tip" && words.size() == 3) {
            std::lock_guard lock{g_tip_mutex};
            g_tip_requests.push_back({BlockHash{uint256S(words[1])}, std::stoi(words[2])});
        } else if (words[0] == "stats" && words.size() == 2) {
            write_stats(words[1]);
            Say("STATS " + words[1]);
        } else if (words[0] == "quit") {
            break;
        }
    }
    write_stats(stats_path);
    Say("BYE");
    std::cout.flush();
    // Cores and threads are torn down with the process.
    _exit(0);
}

} // namespace

int main(int argc, char **argv) {
    try {
        SelectParams(ChainType::REGTEST);
        const std::string cmd{argc > 1 ? argv[1] : ""};
        if (cmd == "fanout" && argc == 7) return Fanout(argv);
        if (cmd == "run") return Run(argc, argv);
        std::cerr << "usage: see the comment at the top of src/bench/snowstorm_peers.cpp\n";
        return 2;
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
