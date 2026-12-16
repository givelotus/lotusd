// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Tools for the sustained Snowstorm benchmark (contrib/bench/snowstorm-sustained):
// fixture transactions signed with the node's own signing code, and a P2P
// sender that offers them to a node at a fixed rate through the node's own
// transport: p2p-v2 frames over WebSocket, as the node accepts by default.
// See contrib/bench/snowstorm-sustained/README.md.
//
//   snowstorm-sustained program SEED
//       The native BIP340 program the fixture key pays to, as hex.
//   snowstorm-sustained fanout SEED COINS_IN FANOUT FEE TXS_OUT COINS_OUT
//       One version 7 transaction per input coin, splitting it into FANOUT
//       equal outputs to the program. Writes the signed transactions as hex
//       lines and the new coins.
//   snowstorm-sustained stream SEED COINS_IN COUNT FEE THREADS OUT [SHAPE]
//       COUNT one-input transactions, round-robin over the coins: transaction
//       i spends the latest output of coin i mod |coins|, so each coin carries
//       a chain and every spend is signed. SHAPE "chain" (the default) gives
//       each transaction one output. SHAPE "pay" makes each a payment: two
//       outputs, a payment of 1-10% of the input and the change, and the chain
//       continues on the change, so every transaction leaves one new coin in
//       the UTXO set. Writes length-prefixed serialized transactions.
//   snowstorm-sustained split SEED COINS_IN ROUNDS FEE THREADS OUT COINS_OUT
//       ROUNDS rounds of one-input two-output transactions: each round spends
//       every coin into two outputs, split 45-55% at random, and both become
//       coins of the next round. The coin set doubles each round, and every
//       coin at the end is an output of a two-output transaction. Writes the
//       transactions in round order (parents first), length-prefixed and
//       serialized, and the final coins.
//   snowstorm-sustained feed STREAM HOST PORTS RATE PER_PORT SECONDS STATS
//       Opens PER_PORT connections to each of the comma-separated PORTS,
//       completes version/verack, and sends the stream's transactions as tx
//       messages at RATE per second in total, transaction k on connection
//       k mod connections, until it is exhausted or SECONDS pass. Writes
//       per-second counts and its own CPU time as JSON. A coin's chain stays
//       on one connection when the coin count is a multiple of the
//       connection count.
//
// Coin files hold one coin per line: txid (hex, display order), output index,
// value in atoms.

#include <chainparams.h>
#include <config.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <key.h>
#include <lotus_v2/signing.h>
#include <lotus_v2/transaction.h>
#include <net.h>
#include <net_websocket_dialer.h>
#include <netaddress.h>
#include <netbase.h>
#include <netmessagemaker.h>
#include <node/protocol_version.h>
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

#include <sys/resource.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

const std::function<std::string(const char *)> G_TRANSLATION_FUN = nullptr;

namespace {

using Clock = std::chrono::steady_clock;

/** The regtest dust floor, atoms (the network profile's dust_limit). */
constexpr int64_t DUST_ATOMS{546};

struct Coin {
    COutPoint outpoint;
    int64_t value{0};
};

struct FixtureKey {
    CKey key;
    std::array<uint8_t, 32> secret{};
    std::vector<uint8_t> program;
    CScript script;
};

FixtureKey MakeKey(const std::string &seed) {
    FixtureKey k;
    uint8_t digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(reinterpret_cast<const uint8_t *>(seed.data()), seed.size()).Finalize(digest);
    k.key.Set(digest, digest + 32, true);
    if (!k.key.IsValid()) throw std::runtime_error("seed gives an invalid key");
    std::copy(k.key.begin(), k.key.end(), k.secret.begin());
    const CPubKey pub{k.key.GetPubKey()};
    // The native x-only BIP340 CHECKSIG program: push 32, x, OP_CHECKSIG (0xbb).
    k.program.push_back(0x20);
    k.program.insert(k.program.end(), pub.begin() + 1, pub.begin() + 33);
    k.program.push_back(0xbb);
    k.script = CScript(k.program.begin(), k.program.end());
    return k;
}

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

/** A version 7 spend of `coin` to outputs of the given values paying the fixture key, signed. */
CTransactionRef Spend(const FixtureKey &k, const Coin &coin, const std::vector<int64_t> &values) {
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    CTxIn in(coin.outpoint, CScript(), CTxIn::SEQUENCE_FINAL);
    in.nFlags = 1;
    lotus::v2::BranchWitness witness;
    witness.script = k.program;
    witness.arguments = {std::vector<uint8_t>(64, 0)};
    in.vWitnesses = {witness};
    mtx.vin.push_back(in);
    for (const int64_t value : values) {
        if (value < DUST_ATOMS) throw std::runtime_error("coin too small for its fee");
        mtx.vout.push_back(V0LeafOutput(value * SATOSHI, k.script));
    }
    const CTxOut spent{V0LeafOutput(coin.value * SATOSHI, k.script)};
    const lotus::v2::Transaction v2tx{CTransaction(mtx).ToV2Transaction()};
    lotus::v2::Hash message{};
    std::string error;
    if (!lotus::v2::SigningMessage(v2tx, lotus::v2::DefaultTxProfile, GetActiveV2ChainId(),
                                   {spent.ToV2Output()}, 0, 0, 0, std::nullopt, message, error)) {
        throw std::runtime_error("signing message: " + error);
    }
    const std::array<uint8_t, 32> aux{};
    std::vector<uint8_t> sig;
    if (!lotus::v2::SignBip340Message(k.secret, message, 0, aux, sig, error)) {
        throw std::runtime_error("sign: " + error);
    }
    mtx.vin[0].vWitnesses[0].arguments[0] = sig;
    return MakeTransactionRef(std::move(mtx));
}

/** A version 7 spend of `coin` to `outputs` equal outputs, after `fee`. */
CTransactionRef SpendEqual(const FixtureKey &k, const Coin &coin, uint32_t outputs, int64_t fee) {
    const int64_t each{(coin.value - fee) / int64_t(outputs)};
    return Spend(k, coin, std::vector<int64_t>(outputs, each));
}

/** A number in [lo, hi) per mille, fixed by the coin and the round. */
int64_t PerMille(const COutPoint &coin, uint64_t round, int64_t lo, int64_t hi) {
    uint8_t digest[CSHA256::OUTPUT_SIZE];
    CSHA256()
        .Write(coin.GetTxId().begin(), 32)
        .Write(reinterpret_cast<const uint8_t *>(&round), sizeof(round))
        .Finalize(digest);
    uint64_t r;
    std::memcpy(&r, digest, sizeof(r));
    return lo + int64_t(r % uint64_t(hi - lo));
}

/** Two outputs, `share` per mille of what is left after `fee`, and the rest. */
CTransactionRef SpendTwo(const FixtureKey &k, const Coin &coin, int64_t share, int64_t fee) {
    const int64_t left{coin.value - fee};
    const int64_t first{std::max<int64_t>(DUST_ATOMS, left * share / 1000)};
    return Spend(k, coin, {first, left - first});
}

/** Writes one length-prefixed serialized transaction. */
void WriteTx(std::ofstream &out, const std::vector<uint8_t> &tx) {
    const uint32_t size = tx.size();
    out.write(reinterpret_cast<const char *>(&size), 4);
    out.write(reinterpret_cast<const char *>(tx.data()), size);
}

std::vector<uint8_t> Serialize(const CTransactionRef &tx) {
    DataStream s{};
    s << *tx;
    return {UCharCast(s.data()), UCharCast(s.data()) + s.size()};
}

/** Runs body(i) for i in [0, n) on `threads` threads; false if any threw. */
template <typename F> bool Parallel(size_t n, unsigned threads, F body) {
    std::vector<std::thread> pool;
    std::atomic<bool> failed{false};
    for (unsigned t = 0; t < threads; ++t) {
        pool.emplace_back([&, t] {
            try {
                for (size_t i = t; i < n; i += threads) body(i);
            } catch (const std::exception &e) {
                std::cerr << e.what() << "\n";
                failed = true;
            }
        });
    }
    for (auto &th : pool) th.join();
    return !failed;
}

void WriteCoins(std::ofstream &out, const CTransactionRef &tx) {
    for (uint32_t n = 0; n < tx->vout.size(); ++n) {
        out << tx->GetId().GetHex() << " " << n << " " << tx->vout[n].nValue / SATOSHI << "\n";
    }
}

int Fanout(char **argv) {
    const FixtureKey k{MakeKey(argv[2])};
    const auto coins{ReadCoins(argv[3])};
    const uint32_t fanout = std::stoul(argv[4]);
    const int64_t fee = std::stoll(argv[5]);
    std::ofstream txs(argv[6]), out(argv[7]);
    for (const auto &coin : coins) {
        const auto tx{SpendEqual(k, coin, fanout, fee)};
        txs << EncodeHexTx(*tx) << "\n";
        WriteCoins(out, tx);
    }
    return 0;
}

int Stream(char **argv, int argc) {
    const FixtureKey k{MakeKey(argv[2])};
    auto coins{ReadCoins(argv[3])};
    const uint64_t count = std::stoull(argv[4]);
    const int64_t fee = std::stoll(argv[5]);
    const unsigned threads = std::max(1, std::stoi(argv[6]));
    std::ofstream out(argv[7], std::ios::binary);
    const std::string shape{argc > 8 ? argv[8] : "chain"};
    if (shape != "chain" && shape != "pay") throw std::runtime_error("shape is chain or pay");
    if (coins.empty()) throw std::runtime_error("no coins");
    uint64_t written{0};
    std::vector<std::vector<uint8_t>> level(coins.size());
    const auto start{Clock::now()};
    // Level by level: the n-th spend of every coin, signed in parallel, written in coin order.
    for (uint64_t round = 0; written < count; ++round) {
        const size_t here = std::min<uint64_t>(coins.size(), count - written);
        const bool ok = Parallel(here, threads, [&](size_t i) {
            if (shape == "chain") {
                const auto tx{SpendEqual(k, coins[i], 1, fee)};
                level[i] = Serialize(tx);
                coins[i] = {COutPoint(tx->GetId(), 0), tx->vout[0].nValue / SATOSHI};
            } else {
                const auto tx{SpendTwo(k, coins[i], PerMille(coins[i].outpoint, round, 10, 100), fee)};
                level[i] = Serialize(tx);
                coins[i] = {COutPoint(tx->GetId(), 1), tx->vout[1].nValue / SATOSHI};
            }
        });
        if (!ok) return 1;
        for (size_t i = 0; i < here; ++i) WriteTx(out, level[i]);
        written += here;
        std::cerr << "signed " << written << " of " << count << " in "
                  << std::chrono::duration<double>(Clock::now() - start).count() << " s\n";
    }
    return out.good() ? 0 : 1;
}

int Split(char **argv) {
    const FixtureKey k{MakeKey(argv[2])};
    auto coins{ReadCoins(argv[3])};
    const uint32_t rounds = std::stoul(argv[4]);
    const int64_t fee = std::stoll(argv[5]);
    const unsigned threads = std::max(1, std::stoi(argv[6]));
    std::ofstream out(argv[7], std::ios::binary);
    const auto start{Clock::now()};
    for (uint32_t round = 0; round < rounds; ++round) {
        std::vector<std::vector<uint8_t>> txs(coins.size());
        std::vector<Coin> next(2 * coins.size());
        const bool ok = Parallel(coins.size(), threads, [&](size_t i) {
            const auto tx{SpendTwo(k, coins[i], PerMille(coins[i].outpoint, round, 450, 550), fee)};
            txs[i] = Serialize(tx);
            for (uint32_t n = 0; n < 2; ++n) {
                next[2 * i + n] = {COutPoint(tx->GetId(), n), tx->vout[n].nValue / SATOSHI};
            }
        });
        if (!ok) return 1;
        for (const auto &tx : txs) WriteTx(out, tx);
        coins = std::move(next);
        std::cerr << "round " << round + 1 << ": " << coins.size() << " coins in "
                  << std::chrono::duration<double>(Clock::now() - start).count() << " s\n";
    }
    std::ofstream coins_out(argv[8]);
    for (const auto &c : coins) {
        coins_out << c.outpoint.GetTxId().GetHex() << " " << c.outpoint.GetN() << " " << c.value << "\n";
    }
    return out.good() && coins_out.good() ? 0 : 1;
}

double Cpu() {
    rusage u{};
    getrusage(RUSAGE_SELF, &u);
    return u.ru_utime.tv_sec + u.ru_utime.tv_usec / 1e6 + u.ru_stime.tv_sec +
           u.ru_stime.tv_usec / 1e6;
}

struct Link {
    std::shared_ptr<Sock> sock;
    std::unique_ptr<P2PV2TransportDeserializer> rx;
    std::vector<uint8_t> out;
    size_t sent{0};
    bool ready{false};
};

void Queue(const Config &cfg, Link &l, CSerializedNetMsg msg) {
    std::vector<uint8_t> header;
    P2PV2TransportSerializer{}.prepareForTransport(cfg, msg, header);
    l.out.insert(l.out.end(), header.begin(), header.end());
    l.out.insert(l.out.end(), msg.data.begin(), msg.data.end());
}

/** Writes what it can and reads what has arrived, answering version and ping. */
void Pump(const Config &cfg, Link &l) {
    if (!l.sock->FlushPending()) throw std::runtime_error("flush failed");
    if (l.sent < l.out.size()) {
        const auto n = l.sock->Send(l.out.data() + l.sent, l.out.size() - l.sent, MSG_NOSIGNAL);
        if (n > 0) l.sent += n;
        else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) throw std::runtime_error("send failed");
        if (l.sent == l.out.size()) {
            l.out.clear();
            l.sent = 0;
        }
    }
    uint8_t buf[65536];
    while (true) {
        const auto n = l.sock->Recv(buf, sizeof(buf), MSG_DONTWAIT);
        if (n == 0) throw std::runtime_error("node closed the link");
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
            throw std::runtime_error(std::string("receive failed: ") + std::strerror(errno));
        }
        Span<const uint8_t> bytes{buf, size_t(n)};
        while (!bytes.empty()) {
            if (l.rx->Read(cfg, bytes) < 0) throw std::runtime_error("bad frame");
            if (!l.rx->Complete()) continue;
            bool reject{false};
            auto m{l.rx->GetMessage(NodeClock::now(), reject)};
            if (reject) continue;
            if (m.m_type == NetMsgType::VERSION) Queue(cfg, l, NetMsg::Make(NetMsgType::VERACK));
            if (m.m_type == NetMsgType::VERACK) l.ready = true;
            if (m.m_type == NetMsgType::PING) {
                uint64_t nonce;
                m.m_recv >> nonce;
                Queue(cfg, l, NetMsg::Make(NetMsgType::PONG, nonce));
            }
        }
    }
}

int Feed(char **argv) {
    std::ifstream stream(argv[2], std::ios::binary);
    if (!stream) throw std::runtime_error("can't read stream");
    const std::string host{argv[3]};
    std::vector<uint16_t> ports;
    for (const auto &p : util::SplitString(argv[4], ',')) ports.push_back(std::stoul(p));
    const double rate = std::stod(argv[5]);
    const size_t conns = ports.size() * std::stoul(argv[6]);
    const double seconds = std::stod(argv[7]);
    GlobalConfig cfg;
    std::vector<Link> links(conns);
    if (!StartP2PWebSocketDialer({}, {}, P2P_WS_PROTOCOL_V2)) throw std::runtime_error("dialer start failed");
    CThreadInterrupt interrupt;
    for (size_t i = 0; i < conns; ++i) {
        // The node's default P2P transport: p2p-v2 frames over WebSocket at /p2p/ws.
        const uint16_t port{ports[i % ports.size()]};
        const auto url{ParseWebSocketURL("ws://" + host + ":" + std::to_string(port) + "/p2p/ws")};
        if (!url) throw std::runtime_error("bad URL");
        auto tcp{ConnectDirectly(LookupNumeric(host, port), true)};
        if (!tcp) throw std::runtime_error("connect failed");
        auto ws{GetWebSocketDialer()(std::move(tcp), *url, interrupt)};
        if (!ws || ws->info->compression != P2PWebSocketCompression::P2P_V2) {
            throw std::runtime_error("p2p-v2 upgrade failed");
        }
        links[i].sock = std::move(ws->sock);
        links[i].rx = std::make_unique<P2PV2TransportDeserializer>(cfg, NodeId(i));
        Queue(cfg, links[i],
              NetMsg::Make(NetMsgType::VERSION, PROTOCOL_VERSION, uint64_t(NODE_NONE),
                           int64_t(time(nullptr)), uint64_t(0), WithParams(CNetAddr::V1, CService{}),
                           uint64_t(NODE_NONE), WithParams(CNetAddr::V1, CService{}),
                           FastRandomContext().rand64(), std::string("/snowstorm-sustained-feed:0.1/"),
                           int32_t(0), true, uint64_t(i),
                           cfg.GetChainParams().GenesisBlock().GetHash()));
    }
    const auto ready_by{Clock::now() + std::chrono::seconds{30}};
    while (true) {
        bool all{true};
        for (size_t i = 0; i < conns; ++i) {
            Pump(cfg, links[i]);
            all &= links[i].ready;
        }
        if (all) break;
        if (Clock::now() > ready_by) throw std::runtime_error("no verack");
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    const double cpu0{Cpu()};
    const auto start{Clock::now()};
    const auto deadline{start + std::chrono::microseconds{int64_t(seconds * 1e6)}};
    uint64_t sent{0};
    std::vector<uint64_t> per_second;
    std::vector<uint8_t> body;
    bool exhausted{false};
    while (!exhausted && Clock::now() < deadline) {
        const double elapsed{std::chrono::duration<double>(Clock::now() - start).count()};
        const uint64_t due = uint64_t(elapsed * rate);
        // Keep each link's unsent bytes bounded, so a node that falls behind
        // shows up as a shortfall against the offered rate, not as memory here.
        while (sent < due) {
            Link &l = links[sent % conns];
            if (l.out.size() - l.sent > (8u << 20)) break;
            uint32_t size;
            if (!stream.read(reinterpret_cast<char *>(&size), 4)) {
                exhausted = true;
                break;
            }
            body.resize(size);
            if (!stream.read(reinterpret_cast<char *>(body.data()), size)) {
                throw std::runtime_error("truncated stream");
            }
            CSerializedNetMsg msg;
            msg.m_type = NetMsgType::TX;
            msg.data = body;
            Queue(cfg, l, std::move(msg));
            ++sent;
            const size_t second = size_t(elapsed);
            if (per_second.size() <= second) per_second.resize(second + 1);
            ++per_second[second];
        }
        for (size_t i = 0; i < conns; ++i) Pump(cfg, links[i]);
        std::this_thread::sleep_for(std::chrono::microseconds{200});
    }
    // Drain what is queued.
    const auto drain_by{Clock::now() + std::chrono::seconds{60}};
    while (Clock::now() < drain_by) {
        bool pending{false};
        for (size_t i = 0; i < conns; ++i) {
            Pump(cfg, links[i]);
            pending |= links[i].sent < links[i].out.size();
        }
        if (!pending) break;
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    UniValue out(UniValue::VOBJ), counts(UniValue::VARR);
    for (const auto c : per_second) counts.push_back(c);
    out.pushKV("sent", sent);
    out.pushKV("exhausted", exhausted);
    out.pushKV("offered_rate", rate);
    out.pushKV("seconds", std::chrono::duration<double>(Clock::now() - start).count());
    out.pushKV("sender_cpu_seconds", Cpu() - cpu0);
    out.pushKV("per_second", counts);
    std::ofstream(argv[8]) << out.write(1) << "\n";
    StopP2PWebSocketDialer();
    return 0;
}

} // namespace

int main(int argc, char **argv) {
    try {
        SelectParams(ChainType::REGTEST);
        ECC_Start();
        const std::string cmd{argc > 1 ? argv[1] : ""};
        if (cmd == "program" && argc == 3) {
            std::cout << HexStr(MakeKey(argv[2]).program) << "\n";
            return 0;
        }
        if (cmd == "fanout" && argc == 8) return Fanout(argv);
        if (cmd == "stream" && (argc == 8 || argc == 9)) return Stream(argv, argc);
        if (cmd == "split" && argc == 9) return Split(argv);
        if (cmd == "feed" && argc == 9) return Feed(argv);
        std::cerr << "usage: see the comment at the top of src/bench/snowstorm_sustained.cpp\n";
        return 2;
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
