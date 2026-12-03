// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Nucleation relay: fixed relay tick and the transaction announcement path.

#include <net_processing.h>

#include <config.h>
#include <common/args.h>
#include <arith_uint256.h>
#include <common/bloom.h>
#include <lotus_v2/commitment.h>
#include <net.h>
#include <net/txrelay_index.h>
#include <net/full_mempool_reconciliation.h>
#include <node/snapshot.h>
#include <policy/fees.h>

#include <net/v2_protocol_handler.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/script.h>
#include <addresstype.h>
#include <stdexcept>
#include <streams.h>
#include <txmempool.h>
#include <util/time.h>
#include <validation.h>

#include <test/util/net.h>
#include <test/util/admission.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <future>
#include <thread>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <set>
#include <vector>

using namespace std::chrono_literals;

namespace {

CService MakeTestIp(uint32_t i) {
    struct in_addr s;
    s.s_addr = i;
    return CService(CNetAddr(s), Params().GetDefaultPort());
}

/** A standalone transaction (unfunded inputs are fine for addUnchecked) */
CTransactionRef MakeTx(FastRandomContext &rng,
                       const std::vector<COutPoint> &prevouts = {}) {
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    if (prevouts.empty()) {
        mtx.vin.emplace_back(COutPoint(TxId(rng.rand256()), 0));
    } else {
        for (const auto &prevout : prevouts) {
            mtx.vin.emplace_back(prevout);
        }
    }
    mtx.vin[0].scriptSig = CScript() << std::vector<uint8_t>(32, 0x42);
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 10000 * SATOSHI;
    mtx.vout[0].scriptPubKey =
        GetScriptForDestination(ScriptHash(CScript() << OP_TRUE));
    return MakeTransactionRef(std::move(mtx));
}

/** Transaction announcements one peer was sent */
struct Sent {
    std::vector<TxId> inv_txids;
    std::vector<TxId> shorttx_txids;
    //! invshort announcements: (epoch_id, short id)
    std::vector<std::pair<uint256, uint64_t>> short_ids;
    //! getshorttx requests
    std::vector<lotus::v2::net::ShortTxRequest> short_requests;
    //! merklixsync summaries
    std::vector<lotus::v2::net::MerklixSyncSummary> summaries;
    std::vector<lotus::v2::net::fullrecon::Offer> full_offers;
    std::vector<lotus::v2::net::fullrecon::Request> full_requests;
    std::vector<lotus::v2::net::fullrecon::Reply> full_replies;
    size_t Total() const {
        return inv_txids.size() + shorttx_txids.size() + short_ids.size();
    }
};

/** A PeerManager with full-relay peers, driven by a mocked relay tick clock */
struct RelayHarness {
    const Config &config;
    std::unique_ptr<ConnmanTestMsg> connman;
    std::unique_ptr<PeerManager> peerman;
    //! Owned by connman (deleted by ClearTestNodes)
    std::vector<CNode *> nodes;

    RelayHarness(node::NodeContext &node_ctx, PeerManager::Options peer_opts)
        : config{node_ctx.chainman->GetConfig()} {
        connman = std::make_unique<ConnmanTestMsg>(config, 123, 456,
                                                   *node_ctx.addrman);
        peer_opts.deterministic_rng = true;
        peerman = PeerManager::make(*connman, *node_ctx.addrman, nullptr,
                                    *node_ctx.chainman, *node_ctx.mempool,
                                    nullptr, peer_opts);
        CConnman::Options opts;
        opts.m_msgproc = {peerman.get()};
        opts.nSendBufferMaxSize = 16 * 1024 * 1024;
        connman->Init(opts);
    }

    ~RelayHarness() {
        for (CNode *node : nodes) {
            peerman->FinalizeNode(config, *node);
        }
        connman->ClearTestNodes();
    }

    CNode &AddPeer(ConnectionType type = ConnectionType::OUTBOUND_FULL_RELAY,
                   ServiceFlags local_services = NODE_NETWORK)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        const NodeId id = NodeId(500 + nodes.size());
        CAddress addr(MakeTestIp(0x0a000001 + uint32_t(nodes.size())),
                      NODE_NONE);
        nodes.push_back(new CNode(id, nullptr, addr, 0, 0, 0, CAddress(), "",
                                  type, type == ConnectionType::INBOUND));
        CNode &node = *nodes.back();
        connman->Handshake(node, true, NODE_NETWORK, local_services,
                           PROTOCOL_VERSION, true);
        connman->AddTestNode(node);
        return node;
    }

    /** Run SendMessages for every peer and collect what each was sent */
    std::map<NodeId, Sent> SendAll()
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        std::map<NodeId, Sent> out;
        for (auto &node : nodes) {
            BOOST_CHECK(peerman->SendMessages(config, node));
            out[node->GetId()] = Drain(*node);
        }
        return out;
    }

    Sent Drain(CNode &node) {
        Sent sent;
        V1TransportDeserializer deserializer(config, node.GetId());
        LOCK(node.cs_vSend);
        for (const auto &chunk : node.vSendMsg) {
            Span<const uint8_t> bytes{chunk};
            while (!bytes.empty()) {
                BOOST_REQUIRE_GE(deserializer.Read(config, bytes), 0);
                if (!deserializer.Complete()) {
                    continue;
                }
                bool rejected = false;
                auto msg = deserializer.GetMessage(NodeClock::time_point{}, rejected);
                BOOST_CHECK(!rejected);
                if ((msg.m_type == NetMsgType::MERKLIXSYNC ||
                     msg.m_type == NetMsgType::GETMERKLIXBUCK ||
                     msg.m_type == NetMsgType::MERKLIXBUCK) &&
                    !msg.m_recv.empty() &&
                    uint8_t(msg.m_recv[0]) == lotus::v2::net::fullrecon::SCOPE) {
                    if (msg.m_type == NetMsgType::MERKLIXSYNC) {
                        lotus::v2::net::fullrecon::Offer offer;
                        msg.m_recv >> offer;
                        sent.full_offers.push_back(std::move(offer));
                    } else if (msg.m_type == NetMsgType::GETMERKLIXBUCK) {
                        lotus::v2::net::fullrecon::Request request;
                        msg.m_recv >> request;
                        sent.full_requests.push_back(std::move(request));
                    } else {
                        lotus::v2::net::fullrecon::Reply reply;
                        msg.m_recv >> reply;
                        sent.full_replies.push_back(std::move(reply));
                    }
                    continue;
                }
                if (msg.m_type == NetMsgType::INV) {
                    std::vector<CInv> invs;
                    msg.m_recv >> invs;
                    for (const auto &inv : invs) {
                        if (inv.IsMsgTx()) {
                            sent.inv_txids.emplace_back(inv.hash);
                        }
                    }
                } else if (msg.m_type == NetMsgType::INVSHORT) {
                    uint256 epoch_id;
                    std::vector<uint64_t> ids;
                    msg.m_recv >> epoch_id >> ids;
                    for (const uint64_t id : ids) {
                        sent.short_ids.emplace_back(epoch_id, id);
                    }
                } else if (msg.m_type == NetMsgType::MERKLIXSYNC) {
                    lotus::v2::net::MerklixSyncSummary summary;
                    msg.m_recv >> summary;
                    sent.summaries.push_back(std::move(summary));
                } else if (msg.m_type == NetMsgType::GETSHORTTX) {
                    lotus::v2::net::ShortTxRequest req;
                    msg.m_recv >> req;
                    sent.short_requests.push_back(std::move(req));
                } else if (msg.m_type == NetMsgType::SHORTTX) {
                    lotus::v2::net::ShortTxResponse response;
                    msg.m_recv >> response;
                    for (const auto &tx : response.txs) {
                        sent.shorttx_txids.push_back(tx->GetId());
                    }
                }
            }
        }
        node.vSendMsg.clear();
        return sent;
    }
};

/** Reference to the previous full-rank-per-turn behavior. Small integrated
 * cases deliberately scan/sort the actual mempool, independently of the
 * persistent queue and admission cursor used by production. */
struct FullScanRelayReference {
    std::set<TxId> pending;
    std::set<TxId> known;
    std::set<TxId> stalled;
    CFeeRate fee_filter{Amount::zero()};
    std::optional<CBloomFilter> bloom;

    void Queue(const TxId &txid) {
        if (!known.count(txid) || stalled.count(txid)) pending.insert(txid);
    }
    void MarkKnown(const TxId &txid) {
        known.insert(txid);
        pending.erase(txid);
    }
    bool Accept(const TxMempoolInfo &info) {
        return info.fee >= fee_filter.GetFee(info.vsize) &&
               (!bloom || bloom->IsRelevantAndUpdate(*info.tx));
    }
    std::vector<TxId> Tick(CTxMemPool &pool, size_t budget) {
        struct Live {
            uint64_t rank;
            TxMempoolInfo info;
        };
        std::vector<Live> live;
        std::vector<TxId> stale;
        {
            LOCK(pool.cs);
            for (const auto &txid : pending) {
                auto it = pool.GetIter(txid);
                if (it) {
                    live.push_back({(**it)->GetEntryId(), pool.info(txid)});
                } else {
                    stale.push_back(txid);
                }
            }
        }
        std::sort(live.begin(), live.end(),
                  [](const Live &a, const Live &b) { return a.rank < b.rank; });
        std::vector<TxId> result;
        for (const auto &entry : live) {
            if (result.size() == budget) break;
            const TxId &txid = entry.info.tx->GetId();
            pending.erase(txid);
            if ((!known.count(txid) || stalled.count(txid)) && Accept(entry.info)) {
                result.push_back(txid);
                known.insert(txid);
                stalled.erase(txid);
            }
        }
        if (result.size() < budget) {
            for (const auto &txid : stale) pending.erase(txid);
        }
        return result;
    }
    std::vector<TxId> MempoolRequest(CTxMemPool &pool) {
        std::vector<TxId> result;
        for (const auto &info : pool.infoAll()) {
            const TxId &txid = info.tx->GetId();
            pending.erase(txid);
            if (Accept(info)) {
                result.push_back(txid);
                known.insert(txid);
            }
        }
        return result;
    }
};

void CheckRelayOrder(const std::vector<TxId> &actual,
                     const std::vector<TxId> &expected) {
    BOOST_REQUIRE_EQUAL(actual.size(), expected.size());
    for (size_t i = 0; i < actual.size(); ++i) {
        BOOST_CHECK(actual[i] == expected[i]);
    }
}

/** Mock the relay tick clock (MockableSteadyClock) for one test */
struct MockTick {
    explicit MockTick(std::chrono::milliseconds start) { Set(start); }
    ~MockTick() { MockableSteadyClock::ClearMockTime(); }
    void Set(std::chrono::milliseconds t) {
        MockableSteadyClock::SetMockTime(t);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(txrelay_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(burst_precompute_preserves_receive_slots) {
    FastRandomContext rng;
    std::vector<CTransactionRef> txs;
    for (size_t i = 0; i < 24; ++i) txs.push_back(MakeTx(rng));
    // Repeated bodies, a null slot and a malformed member must not shift
    // results onto a different transaction or suppress subsequent work.
    txs[2] = txs[0];
    txs[7].reset();
    CMutableTransaction duplicate_inputs(*txs[11]);
    duplicate_inputs.vin.push_back(duplicate_inputs.vin.front());
    txs[11] = MakeTransactionRef(std::move(duplicate_inputs));
    const auto checks = PrecomputeTxRelayBatch(txs);
    BOOST_REQUIRE_EQUAL(checks.size(), txs.size());
    for (size_t i = 0; i < txs.size(); ++i) {
        const auto &check = checks[i];
        BOOST_CHECK_EQUAL(check.regular_tx_checked, bool(txs[i]));
        if (txs[i]) {
            BOOST_CHECK(check.txid == txs[i]->GetId());
            BOOST_CHECK_EQUAL(check.regular_tx_valid, i != 11);
        }
        // Precomputation cannot manufacture a reusable script verdict.
        BOOST_CHECK(check.spent_outputs.empty());
        BOOST_CHECK(!check.standard.ran);
        BOOST_CHECK(!check.consensus.ran);
    }
    BOOST_CHECK_EQUAL(checks[11].regular_tx_state.GetRejectReason(),
                      "bad-txns-inputs-duplicate");
    BOOST_CHECK(PrecomputeTxRelayBatch({}).empty());
    const auto one = PrecomputeTxRelayBatch({txs[0]});
    BOOST_REQUIRE_EQUAL(one.size(), 1U);
    BOOST_CHECK(one[0].regular_tx_valid);
}

BOOST_FIXTURE_TEST_CASE(burst_precompute_keeps_signature_verification,
                        TestChain100Setup) {
    auto wallet = admission_test::MakeWallet();
    admission_test::FundWallet(*this, wallet, 8);
    std::vector<CTransactionRef> txs;
    for (const auto &output : wallet.outputs) {
        txs.push_back(admission_test::SignedSpend(wallet, {output}, 1, true));
    }
    CMutableTransaction bad_signature(*txs[3]);
    bad_signature.vin[0].scriptSig[5] ^= 1;
    txs[3] = MakeTransactionRef(std::move(bad_signature));
    const auto checks = PrecomputeTxRelayBatch(txs);
    BOOST_REQUIRE_EQUAL(checks.size(), txs.size());
    LOCK(cs_main);
    for (size_t i = 0; i < txs.size(); ++i) {
        BOOST_REQUIRE(checks[i].regular_tx_valid);
        const auto ordinary = m_node.chainman->ProcessTransaction(
            txs[i], /*test_accept=*/true);
        const auto staged = m_node.chainman->ProcessTransaction(
            txs[i], /*test_accept=*/true, {}, &checks[i]);
        BOOST_CHECK(ordinary.m_result_type == staged.m_result_type);
        BOOST_CHECK_EQUAL(ordinary.m_state.GetRejectReason(),
                          staged.m_state.GetRejectReason());
        BOOST_CHECK_EQUAL(staged.m_state.IsValid(), i != 3);
        // Even a valid regular result from another slot is advisory only.
        const auto mismatched = m_node.chainman->ProcessTransaction(
            txs[i], /*test_accept=*/true, {}, &checks[(i + 1) % checks.size()]);
        BOOST_CHECK(mismatched.m_result_type == ordinary.m_result_type);
        BOOST_CHECK_EQUAL(mismatched.m_state.GetRejectReason(),
                          ordinary.m_state.GetRejectReason());
    }
    LOCK(m_node.mempool->cs);
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}

// The last owner of an old epoch tears down a whole tree. That must be the thread
// changing the epoch, not a reader on a network thread.
BOOST_AUTO_TEST_CASE(replaced_epochs_are_not_freed_by_their_readers) {
    txrelay::TxRelayIndex index;
    const auto epoch = [](uint8_t id) {
        return txrelay::EpochKey{uint256{id}, id, uint64_t{id} + 1};
    };
    const auto no_txs = [] { return txrelay::TxRelayIndex::Snapshot{}; };
    index.SetEpoch(epoch(1), no_txs);
    // With no reader, nothing stays behind.
    index.SetEpoch(epoch(2), no_txs);
    index.SetEpoch(epoch(3), no_txs);
    BOOST_CHECK_EQUAL(index.RetiredEpochSnapshots(), 0U);

    // A reader holds the snapshot across the change, then finishes.
    bool once{false};
    index.ForEachEpoch([&](const txrelay::EpochKey &) {
        if (!once) {
            once = true;
            index.SetEpoch(epoch(4), no_txs);
        }
    });
    BOOST_CHECK_EQUAL(index.RetiredEpochSnapshots(), 1U);

    // The next change frees it, on its own thread.
    index.SetEpoch(epoch(5), no_txs);
    BOOST_CHECK_EQUAL(index.RetiredEpochSnapshots(), 0U);
}

BOOST_AUTO_TEST_CASE(relay_tick_alignment) {
    constexpr auto tick{std::chrono::microseconds{10ms}};
    // Strictly after now, on a multiple of the tick.
    BOOST_CHECK(NextRelayTick(0us, tick) == 10ms);
    BOOST_CHECK(NextRelayTick(1us, tick) == 10ms);
    BOOST_CHECK(NextRelayTick(9999us, tick) == 10ms);
    BOOST_CHECK(NextRelayTick(10ms, tick) == 20ms);
    BOOST_CHECK(NextRelayTick(10001us, tick) == 20ms);
    BOOST_CHECK(NextRelayTick(123'456'789us, tick) == 123'460ms);
    // Two peers that sent at different times within the same tick next
    // send at the same boundary.
    BOOST_CHECK(NextRelayTick(20'001us, tick) == NextRelayTick(29'999us, tick));
    for (int64_t t = 0; t < 100'000; t += 777) {
        const auto next{NextRelayTick(std::chrono::microseconds{t}, tick)};
        BOOST_CHECK(next > std::chrono::microseconds{t});
        BOOST_CHECK(next - std::chrono::microseconds{t} <= tick);
        BOOST_CHECK_EQUAL(next.count() % tick.count(), 0);
    }
    // A non-positive tick sends immediately.
    BOOST_CHECK(NextRelayTick(5us, 0us) == 5us);
}

BOOST_AUTO_TEST_CASE(peers_share_one_relay_tick) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{1'000'001ms};
    PeerManager::Options opts;
    opts.txrelay_tick = 10ms;
    RelayHarness h{m_node, opts};
    CNode &outbound = h.AddPeer(ConnectionType::OUTBOUND_FULL_RELAY);
    // The first SendMessages after the handshake makes a peer relay-ready.
    BOOST_CHECK(h.peerman->SendMessages(h.config, &outbound));
    h.Drain(outbound);
    clock.Set(1'000'004ms);
    CNode &inbound = h.AddPeer(ConnectionType::INBOUND);
    BOOST_CHECK(h.peerman->SendMessages(h.config, &inbound));
    h.Drain(inbound);

    FastRandomContext rng{true};
    std::vector<CTransactionRef> txs;
    TestMemPoolEntryHelper entry;
    for (int i = 0; i < 5; ++i) {
        txs.push_back(MakeTx(rng));
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->addUnchecked(entry.FromTx(txs.back()));
    }
    h.peerman->RelayTransactionBatch(txs);

    // Within the tick: nothing yet, for either peer.
    clock.Set(1'000'009ms);
    for (const auto &[id, sent] : h.SendAll()) {
        BOOST_CHECK_EQUAL(sent.Total(), 0U);
    }
    // At the shared boundary both peers announce everything.
    clock.Set(1'000'010ms);
    for (const auto &[id, sent] : h.SendAll()) {
        BOOST_CHECK_EQUAL(sent.Total(), txs.size());
    }
    // Nothing is announced twice.
    clock.Set(1'000'020ms);
    for (const auto &[id, sent] : h.SendAll()) {
        BOOST_CHECK_EQUAL(sent.Total(), 0U);
    }

    // A transaction queued just after a boundary waits for the next one.
    auto late{MakeTx(rng)};
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->addUnchecked(entry.FromTx(late));
    }
    clock.Set(1'000'021ms);
    h.peerman->RelayTransaction(late->GetId());
    for (const auto &[id, sent] : h.SendAll()) {
        BOOST_CHECK_EQUAL(sent.Total(), 0U);
    }
    clock.Set(1'000'030ms);
    for (const auto &[id, sent] : h.SendAll()) {
        BOOST_REQUIRE_EQUAL(sent.inv_txids.size(), 1U);
        BOOST_CHECK(sent.inv_txids[0] == late->GetId());
    }
}

BOOST_AUTO_TEST_CASE(fanout_formula) {
    // clamp(max(min, ceil(pct x n)), min, max)
    BOOST_CHECK_EQUAL(TxRelayFanout(0, 8, 0.25, 32), 8U);
    BOOST_CHECK_EQUAL(TxRelayFanout(4, 8, 0.25, 32), 8U);  // n < min
    BOOST_CHECK_EQUAL(TxRelayFanout(32, 8, 0.25, 32), 8U); // pct x n == min
    BOOST_CHECK_EQUAL(TxRelayFanout(33, 8, 0.25, 32), 9U); // ceil
    BOOST_CHECK_EQUAL(TxRelayFanout(40, 8, 0.25, 32), 10U);
    BOOST_CHECK_EQUAL(TxRelayFanout(128, 8, 0.25, 32), 32U); // == max
    BOOST_CHECK_EQUAL(TxRelayFanout(129, 8, 0.25, 32), 32U); // capped
    BOOST_CHECK_EQUAL(TxRelayFanout(5000, 8, 0.25, 32), 32U);
    // Floating point: 0.1 x 30 must stay 3, not become 4.
    BOOST_CHECK_EQUAL(TxRelayFanout(30, 1, 0.1, 100), 3U);
    // Fixed fan-out (pct 0), flooding (pct 1 with a large max).
    BOOST_CHECK_EQUAL(TxRelayFanout(50, 2, 0.0, 2), 2U);
    BOOST_CHECK_EQUAL(TxRelayFanout(50, 1, 1.0, 1000), 50U);
    // A max below the min is raised to the min.
    BOOST_CHECK_EQUAL(TxRelayFanout(50, 8, 0.25, 4), 8U);
}

namespace {
/** Peers (by id) that were sent an announcement for txid */
std::set<NodeId> SentTo(const std::map<NodeId, Sent> &sent, const TxId &txid) {
    std::set<NodeId> out;
    for (const auto &[id, s] : sent) {
        if (std::find(s.inv_txids.begin(), s.inv_txids.end(), txid) !=
                s.inv_txids.end() ||
            std::find(s.shorttx_txids.begin(), s.shorttx_txids.end(), txid) !=
                s.shorttx_txids.end()) {
            out.insert(id);
        }
    }
    return out;
}

void AddToMempool(node::NodeContext &node, const CTransactionRef &tx,
                  bool local = false) {
    TestMemPoolEntryHelper entry;
    LOCK2(cs_main, node.mempool->cs);
    node.mempool->addUnchecked(entry.FromTx(tx));
    if (local) {
        node.mempool->AddUnbroadcastTx(tx->GetId());
    }
}
} // namespace

BOOST_AUTO_TEST_CASE(fanout_selection) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{3'000'000ms};
    RelayHarness h{m_node, PeerManager::Options{}};
    for (int i = 0; i < 40; ++i) {
        h.AddPeer(i % 2 ? ConnectionType::INBOUND
                        : ConnectionType::OUTBOUND_FULL_RELAY);
    }
    h.SendAll();
    const size_t k{TxRelayFanout(40, DEFAULT_TXRELAY_FANOUT_MIN,
                                 DEFAULT_TXRELAY_FANOUT_PCT,
                                 DEFAULT_TXRELAY_FANOUT_MAX)};
    BOOST_REQUIRE_EQUAL(k, 10U);
    FastRandomContext rng{true};
    auto ms{3'000'000ms};

    // Relayed transactions go to exactly k peers each, picked at random.
    std::set<NodeId> reached;
    for (int i = 0; i < 20; ++i) {
        auto tx{MakeTx(rng)};
        AddToMempool(m_node, tx);
        h.peerman->RelayTransaction(tx->GetId());
        clock.Set(ms += 10ms);
        const auto to{SentTo(h.SendAll(), tx->GetId())};
        BOOST_CHECK_EQUAL(to.size(), k);
        reached.insert(to.begin(), to.end());
    }
    BOOST_CHECK_GT(reached.size(), 30U);

    // A transaction this node originated goes to every peer.
    auto local_tx{MakeTx(rng)};
    AddToMempool(m_node, local_tx, /*local=*/true);
    h.peerman->RelayTransaction(local_tx->GetId());
    clock.Set(ms += 10ms);
    BOOST_CHECK_EQUAL(SentTo(h.SendAll(), local_tx->GetId()).size(), 40U);

    // Peers known to have it are not candidates; fewer than k candidates
    // all get it.
    auto known_tx{MakeTx(rng)};
    AddToMempool(m_node, known_tx);
    for (size_t i = 0; i < 35; ++i) {
        h.peerman->MarkPeerKnownTx(h.nodes[i]->GetId(), known_tx->GetId());
    }
    h.peerman->RelayTransaction(known_tx->GetId());
    clock.Set(ms += 10ms);
    const auto to_unknown{SentTo(h.SendAll(), known_tx->GetId())};
    BOOST_CHECK_EQUAL(to_unknown.size(), 5U);
    for (size_t i = 35; i < 40; ++i) {
        BOOST_CHECK(to_unknown.count(h.nodes[i]->GetId()));
    }

    // A child is announced to (at least) every peer its parent went to.
    for (int round = 0; round < 5; ++round) {
        auto parent{MakeTx(rng)};
        AddToMempool(m_node, parent);
        h.peerman->RelayTransaction(parent->GetId());
        clock.Set(ms += 10ms);
        const auto parent_to{SentTo(h.SendAll(), parent->GetId())};
        BOOST_CHECK_EQUAL(parent_to.size(), k);
        auto child{MakeTx(rng, {COutPoint(parent->GetId(), 0)})};
        AddToMempool(m_node, child);
        h.peerman->RelayTransaction(child->GetId());
        clock.Set(ms += 10ms);
        const auto child_to{SentTo(h.SendAll(), child->GetId())};
        BOOST_CHECK_GE(child_to.size(), k);
        for (const NodeId id : parent_to) {
            BOOST_CHECK(child_to.count(id));
        }
    }
}

BOOST_AUTO_TEST_CASE(per_tick_rate_budget) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{4'000'000ms};
    PeerManager::Options opts;
    opts.txrelay_rate_max = 1000; // x 10 ms = 10 per tick
    RelayHarness h{m_node, opts};
    CNode &peer = h.AddPeer();
    h.SendAll();
    FastRandomContext rng{true};
    std::vector<CTransactionRef> txs;
    for (int i = 0; i < 25; ++i) {
        txs.push_back(MakeTx(rng));
        AddToMempool(m_node, txs.back());
    }
    h.peerman->RelayTransactionBatch(txs);
    size_t total{0};
    for (const size_t expect : {10U, 10U, 5U, 0U}) {
        clock.Set(4'000'000ms +
                  10ms * (1 + total / 10 + (expect == 0 ? 1 : 0)));
        const size_t n{h.SendAll()[peer.GetId()].Total()};
        BOOST_CHECK_EQUAL(n, expect);
        total += n;
    }
    BOOST_CHECK_EQUAL(total, 25U);
}

BOOST_AUTO_TEST_CASE(persistent_inventory_matches_full_scan_across_mutations) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{4'100'000ms};
    PeerManager::Options opts;
    opts.txrelay_rate_max = 200; // Two successful announcements per tick.
    opts.txrelay_shortids = false;
    opts.txrecon_interval = 0ms;
    RelayHarness h{m_node, opts};
    CNode &peer = h.AddPeer();
    h.SendAll();
    FastRandomContext rng{uint256{42}};
    TestMemPoolEntryHelper entry;
    std::vector<CTransactionRef> txs;
    FullScanRelayReference reference;
    for (size_t i = 0; i < 9; ++i) {
        txs.push_back(MakeTx(rng));
        if (i < 8) AddToMempool(m_node, txs.back());
        reference.Queue(txs.back()->GetId());
    }
    // Last body is initially absent, but must remain eligible for promotion
    // while preceding live bodies consume the whole successful-send budget.
    h.peerman->RelayTransactionBatch(txs);
    h.peerman->MarkPeerKnownTx(peer.GetId(), txs[1]->GetId());
    reference.MarkKnown(txs[1]->GetId());
    h.peerman->MarkPeerKnownTxBatch(peer.GetId(),
                                   std::span<const CTransactionRef>{txs}.subspan(2, 1));
    reference.MarkKnown(txs[2]->GetId());
    auto tick = [&](std::chrono::milliseconds time)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        const auto expected = reference.Tick(*m_node.mempool, 2);
        clock.Set(time);
        const auto sent = h.SendAll();
        CheckRelayOrder(sent.at(peer.GetId()).inv_txids, expected);
        BOOST_CHECK(sent.at(peer.GetId()).shorttx_txids.empty());
        return expected;
    };
    CheckRelayOrder(tick(4'100'010ms), {txs[0]->GetId(), txs[3]->GetId()});
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->removeRecursive(*txs[4], MemPoolRemovalReason::CONFLICT);
        m_node.mempool->removeRecursive(*txs[6], MemPoolRemovalReason::CONFLICT);
        // Same TxId, fresh admission incarnation/rank, still queued.
        m_node.mempool->addUnchecked(entry.FromTx(txs[6]));
    }
    CheckRelayOrder(tick(4'100'020ms), {txs[5]->GetId(), txs[7]->GetId()});
    AddToMempool(m_node, txs[8]);
    const auto newest = MakeTx(rng);
    AddToMempool(m_node, newest);
    reference.Queue(newest->GetId());
    h.peerman->RelayTransaction(newest->GetId());
    CheckRelayOrder(tick(4'100'030ms), {txs[6]->GetId(), txs[8]->GetId()});
    CheckRelayOrder(tick(4'100'040ms), {newest->GetId()});
    BOOST_CHECK(reference.pending.empty());

    // The global cursor is now ahead of txs[0]'s admission. A new peer's
    // direct enqueue must obtain that older current rank, not wait for a
    // suffix that will never mention it again.
    CNode &second = h.AddPeer();
    h.SendAll();
    h.peerman->RelayTransaction(txs[0]->GetId());
    clock.Set(4'100'050ms);
    const auto old_admission = h.SendAll();
    BOOST_CHECK(old_admission.at(peer.GetId()).inv_txids.empty());
    CheckRelayOrder(old_admission.at(second.GetId()).inv_txids, {txs[0]->GetId()});

    // Known inventory is still eligible while Avalanche-stalled. The marker
    // is erased only after emission, so a later ordinary repeat is suppressed.
    h.peerman->UnitTestSetStalledTx(peer.GetId(), txs[0]->GetId(), true);
    reference.stalled.insert(txs[0]->GetId());
    reference.Queue(txs[0]->GetId());
    h.peerman->RelayTransaction(txs[0]->GetId());
    CheckRelayOrder(tick(4'100'060ms), {txs[0]->GetId()});
    BOOST_CHECK(reference.stalled.empty());
    h.peerman->RelayTransaction(txs[0]->GetId());
    BOOST_CHECK(tick(4'100'070ms).empty());
}

BOOST_AUTO_TEST_CASE(persistent_inventory_preserves_fee_bloom_and_bip35) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{4'200'000ms};
    PeerManager::Options opts;
    opts.txrelay_rate_max = 200;
    opts.txrelay_shortids = false;
    opts.txrecon_interval = 0ms;
    RelayHarness h{m_node, opts};
    CNode &peer = h.AddPeer(ConnectionType::OUTBOUND_FULL_RELAY,
                          ServiceFlags(NODE_NETWORK | NODE_BLOOM));
    h.SendAll();
    std::atomic<bool> interrupt{false};
    const std::vector<uint8_t> marker(32, 0x7b);
    FullScanRelayReference reference;
    reference.fee_filter = CFeeRate(1000 * SATOSHI);
    reference.bloom.emplace(100, 0.000000001, 42, BLOOM_UPDATE_ALL);
    reference.bloom->insert(marker);
    {
        DataStream fee;
        fee << 1000 * SATOSHI;
        h.peerman->ProcessMessage(h.config, peer, NetMsgType::FEEFILTER,
                                  fee, NodeClock::time_point{}, interrupt);
        DataStream filter;
        filter << *reference.bloom;
        h.peerman->ProcessMessage(h.config, peer, NetMsgType::FILTERLOAD,
                                  filter, NodeClock::time_point{}, interrupt);
    }
    FastRandomContext rng{uint256{43}};
    auto marked = [&] {
        CMutableTransaction tx{*MakeTx(rng)};
        tx.vout[0].scriptPubKey = CScript() << marker << OP_DROP << OP_TRUE;
        return MakeTransactionRef(tx);
    };
    const auto unrelated = MakeTx(rng);
    const auto low_parent = marked();
    const auto low_child = MakeTx(rng, {COutPoint{low_parent->GetId(), 0}});
    const auto parent = marked();
    const auto child = MakeTx(rng, {COutPoint{parent->GetId(), 0}});
    std::vector<CTransactionRef> txs{unrelated, low_parent, low_child, parent, child};
    {
        LOCK2(cs_main, m_node.mempool->cs);
        TestMemPoolEntryHelper entry;
        for (const auto &tx : txs) {
            m_node.mempool->addUnchecked(
                entry.Fee(tx == low_parent ? Amount::zero() : 1000 * SATOSHI).FromTx(tx));
            reference.Queue(tx->GetId());
        }
    }
    h.peerman->RelayTransactionBatch(txs);
    const auto expected = reference.Tick(*m_node.mempool, 2);
    CheckRelayOrder(expected, {parent->GetId(), child->GetId()});
    clock.Set(4'200'010ms);
    CheckRelayOrder(h.SendAll().at(peer.GetId()).inv_txids, expected);

    const auto late_low = marked();
    const auto late_good = marked();
    const auto late_unrelated = MakeTx(rng);
    std::vector<CTransactionRef> late{late_low, late_good, late_unrelated};
    {
        LOCK2(cs_main, m_node.mempool->cs);
        TestMemPoolEntryHelper entry;
        for (const auto &tx : late) {
            m_node.mempool->addUnchecked(
                entry.Fee(tx == late_low ? Amount::zero() : 1000 * SATOSHI).FromTx(tx));
            reference.Queue(tx->GetId());
        }
    }
    h.peerman->RelayTransactionBatch(late);
    DataStream request;
    h.peerman->ProcessMessage(h.config, peer, NetMsgType::MEMPOOL,
                              request, NodeClock::time_point{}, interrupt);
    // BIP35 bypasses known suppression and the normal two-item budget. It
    // also erases queued live entries before its fee/Bloom decision.
    const auto requested = reference.MempoolRequest(*m_node.mempool);
    BOOST_CHECK_GT(requested.size(), 2U);
    clock.Set(4'200'020ms);
    CheckRelayOrder(h.SendAll().at(peer.GetId()).inv_txids, requested);
    BOOST_CHECK(reference.pending.empty());
    DataStream clear, fee;
    fee << Amount::zero();
    h.peerman->ProcessMessage(h.config, peer, NetMsgType::FILTERCLEAR,
                              clear, NodeClock::time_point{}, interrupt);
    h.peerman->ProcessMessage(h.config, peer, NetMsgType::FEEFILTER,
                              fee, NodeClock::time_point{}, interrupt);
    clock.Set(4'200'030ms);
    BOOST_CHECK(h.SendAll().at(peer.GetId()).inv_txids.empty());
    BOOST_CHECK(!peer.fDisconnect);
}

BOOST_AUTO_TEST_CASE(persistent_inventory_unchanged_turn_has_bounded_lookup_work) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{4'300'000ms};
    PeerManager::Options opts;
    opts.txrelay_rate_max = 300; // Three per peer per tick.
    opts.txrelay_fanout_min = opts.txrelay_fanout_max = 2;
    opts.txrelay_shortids = false;
    opts.txrecon_interval = 0ms;
    RelayHarness h{m_node, opts};
    h.AddPeer();
    h.AddPeer();
    h.SendAll();
    FastRandomContext rng{uint256{44}};
    std::vector<CTransactionRef> txs;
    {
        LOCK2(cs_main, m_node.mempool->cs);
        CTxMemPool::ScopedSnapshotDefer defer(*m_node.mempool);
        TestMemPoolEntryHelper entry;
        for (size_t i = 0; i < 2048; ++i) {
            txs.push_back(MakeTx(rng));
            m_node.mempool->addUnchecked(entry.FromTx(txs.back()));
        }
    }
    h.peerman->RelayTransactionBatch(txs);
    clock.Set(4'300'010ms);
    h.SendAll();
    const auto before = h.peerman->GetRelayInventoryWorkForTest();
    clock.Set(4'300'020ms);
    const auto sent = h.SendAll();
    for (const auto &[id, messages] : sent) {
        CheckRelayOrder(messages.inv_txids,
                        {txs[3]->GetId(), txs[4]->GetId(), txs[5]->GetId()});
    }
    const auto after = h.peerman->GetRelayInventoryWorkForTest();
    BOOST_CHECK_EQUAL(after.enqueue_rank_lookups, before.enqueue_rank_lookups);
    BOOST_CHECK_EQUAL(after.new_admission_facts, before.new_admission_facts);
    BOOST_CHECK_EQUAL(after.peer_suffix_checks, before.peer_suffix_checks);
    // Nothing has been removed since the ranks were looked up, so what those
    // lookups recorded is still good, and selection needn't repeat them.
    BOOST_CHECK_EQUAL(after.authoritative_lookups, before.authoritative_lookups);
    BOOST_CHECK_EQUAL(after.selection_chunks - before.selection_chunks, 2U);
    const auto newest = MakeTx(rng);
    AddToMempool(m_node, newest);
    h.peerman->RelayTransaction(newest->GetId());
    clock.Set(4'300'030ms);
    h.SendAll();
    const auto added = h.peerman->GetRelayInventoryWorkForTest();
    BOOST_CHECK_EQUAL(added.enqueue_rank_lookups - after.enqueue_rank_lookups, 1U);
    BOOST_CHECK_EQUAL(added.new_admission_facts - after.new_admission_facts, 1U);
    BOOST_CHECK_EQUAL(added.peer_suffix_checks - after.peer_suffix_checks, 2U);
    BOOST_CHECK_EQUAL(added.authoritative_lookups, after.authoritative_lookups);
}

BOOST_AUTO_TEST_CASE(relay_selection_rechecks_recorded_facts_after_a_removal) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{4'400'000ms};
    PeerManager::Options opts;
    opts.txrelay_rate_max = 200;
    opts.txrelay_shortids = false;
    opts.txrecon_interval = 0ms;
    RelayHarness h{m_node, opts};
    CNode &peer = h.AddPeer();
    h.SendAll();
    FastRandomContext rng{uint256{45}};
    std::vector<CTransactionRef> txs;
    for (size_t i = 0; i < 4; ++i) {
        txs.push_back(MakeTx(rng));
        AddToMempool(m_node, txs.back());
    }
    h.peerman->RelayTransactionBatch(txs);

    // Two per tick. Nothing has been removed yet, so these need no lookup.
    clock.Set(4'400'010ms);
    CheckRelayOrder(h.SendAll().at(peer.GetId()).inv_txids,
                    {txs[0]->GetId(), txs[1]->GetId()});
    const auto before = h.peerman->GetRelayInventoryWorkForTest();

    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->removeRecursive(*txs[2], MemPoolRemovalReason::CONFLICT);
    }

    // Selection can't trust the facts recorded for the removed transaction, and
    // must not announce it however good they look.
    clock.Set(4'400'020ms);
    CheckRelayOrder(h.SendAll().at(peer.GetId()).inv_txids, {txs[3]->GetId()});
    const auto after = h.peerman->GetRelayInventoryWorkForTest();
    BOOST_CHECK(after.authoritative_lookups > before.authoritative_lookups);
}

BOOST_AUTO_TEST_CASE(shortid_index_epochs_and_collisions) {
    using txrelay::TxRelayIndex;
    FastRandomContext rng{true};
    const auto key1{txrelay::MakeEpochKey(BlockHash{rng.rand256()}, 100)};
    const auto key2{txrelay::MakeEpochKey(BlockHash{rng.rand256()}, 101)};
    const auto key3{txrelay::MakeEpochKey(BlockHash{rng.rand256()}, 102)};
    BOOST_CHECK(key1.k0 != key2.k0 || key1.k1 != key2.k1);
    // Deterministic: every node derives the same key for the same tip.
    BOOST_CHECK(txrelay::MakeEpochKey(BlockHash{key1.epoch_id}, 100) == key1);

    // Request keys round-trip and never parse under another epoch.
    const uint64_t sid{0x0123456789abcdefULL};
    const uint256 rkey{txrelay::ShortIdRequestKey(key1.epoch_id, sid)};
    BOOST_CHECK(txrelay::ParseShortIdRequestKey(rkey, key1.epoch_id) == sid);
    BOOST_CHECK(!txrelay::ParseShortIdRequestKey(rkey, key2.epoch_id));
    BOOST_CHECK(!txrelay::ParseShortIdRequestKey(rng.rand256(), key1.epoch_id));

    TxRelayIndex index;
    BOOST_CHECK(!index.Current());
    std::vector<std::pair<TxId, std::chrono::microseconds>> mempool;
    for (int i = 0; i < 50; ++i) {
        mempool.emplace_back(TxId{rng.rand256()},
                             std::chrono::microseconds{i * 1'000'000});
    }
    index.SetEpoch(key1, [&] { return mempool; });
    BOOST_CHECK(index.Current() == key1);
    BOOST_CHECK_EQUAL(index.Size(), 50U);
    const TxId &a{mempool[0].first};
    std::vector<TxId> out;
    BOOST_CHECK(index.Find(key1.epoch_id, index.ShortId(key1, a), &out) ==
                TxRelayIndex::Lookup::HAVE);
    BOOST_REQUIRE_EQUAL(out.size(), 1U);
    BOOST_CHECK(out[0] == a);
    BOOST_CHECK(index.Find(key2.epoch_id, 1) ==
                TxRelayIndex::Lookup::UNKNOWN_EPOCH);

    // A new epoch re-keys; the previous one stays readable, an older one
    // is dropped.
    index.Remove(a);
    BOOST_CHECK(index.Find(key1.epoch_id, index.ShortId(key1, a)) ==
                TxRelayIndex::Lookup::MISSING);
    index.SetEpoch(key2, [&] {
        return TxRelayIndex::Snapshot{mempool.begin() + 1, mempool.end()};
    });
    BOOST_CHECK(index.Current() == key2);
    BOOST_CHECK(index.FindEpoch(key1.epoch_id) == key1);
    const TxId &b{mempool[1].first};
    BOOST_CHECK(index.Find(key1.epoch_id, index.ShortId(key1, b)) ==
                TxRelayIndex::Lookup::HAVE);
    BOOST_CHECK(index.Find(key2.epoch_id, index.ShortId(key2, b)) ==
                TxRelayIndex::Lookup::HAVE);
    // Removal affects only the current epoch.
    index.Remove(b);
    BOOST_CHECK(index.Find(key1.epoch_id, index.ShortId(key1, b)) ==
                TxRelayIndex::Lookup::HAVE);
    index.SetEpoch(key3, [] { return TxRelayIndex::Snapshot{}; });
    BOOST_CHECK(!index.FindEpoch(key1.epoch_id));
    BOOST_CHECK(index.FindEpoch(key2.epoch_id));

    // Window: transactions admitted since a time, still indexed.
    TxRelayIndex window_index;
    window_index.SetEpoch(key1, [&] { return mempool; });
    const auto recent{
        window_index.AdmittedSince(std::chrono::microseconds{40'000'000})};
    BOOST_CHECK_EQUAL(recent.size(), 10U);
    window_index.Remove(mempool[45].first);
    window_index.Add(TxId{rng.rand256()},
                     std::chrono::microseconds{60'000'000});
    BOOST_CHECK_EQUAL(
        window_index.AdmittedSince(std::chrono::microseconds{40'000'000})
            .size(),
        10U);
    window_index.PruneWindow(std::chrono::microseconds{45'000'000});
    BOOST_CHECK_EQUAL(
        window_index.AdmittedSince(std::chrono::microseconds{0}).size(), 5U);

    // Collisions (forced with 4-bit ids): both are kept under the id and
    // counted.
    TxRelayIndex narrow{4};
    narrow.SetEpoch(key1, [&] { return mempool; });
    BOOST_CHECK_GT(narrow.Collisions(), 30U);
    size_t total{0};
    for (uint64_t id = 1; id < 16; ++id) {
        std::vector<TxId> under;
        narrow.Find(key1.epoch_id, id, &under);
        total += under.size();
    }
    BOOST_CHECK_EQUAL(total, 50U);
}

namespace {
std::vector<TxId>
PinnedWindowIds(const txrelay::TxRelayIndex::WindowTree &tree) {
    std::vector<TxId> ids;
    tree.forEachLeaf([&](const auto &entry) {
        ids.push_back(entry->txid);
        return true;
    });
    return ids;
}
} // namespace

// Admission can evict a batch member before the caller relays the batch. By then
// the removal has passed, so relaying it must not put it back in the index.
BOOST_FIXTURE_TEST_CASE(relaying_a_departed_transaction_leaves_no_trace,
                        TestingSetup) {
    FastRandomContext rng{true};
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{1'000'001ms};
    PeerManager::Options opts;
    opts.txrelay_tick = 10ms;
    RelayHarness h{m_node, opts};
    CNode &peer = h.AddPeer(ConnectionType::OUTBOUND_FULL_RELAY);
    BOOST_CHECK(h.peerman->SendMessages(h.config, &peer));
    h.Drain(peer);

    TestMemPoolEntryHelper entry;
    const CTransactionRef kept{MakeTx(rng)};
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->addUnchecked(entry.FromTx(kept));
    }
    // Relaying something starts the index's first epoch at the next tick.
    h.peerman->RelayTransaction(kept->GetId());
    clock.Set(1'000'020ms);
    BOOST_CHECK_EQUAL(h.SendAll().at(peer.GetId()).Total(), 1U);
    BOOST_REQUIRE_EQUAL(h.peerman->GetTxRelayIndexSizeForTest(), 1U);

    const CTransactionRef gone_in_batch{MakeTx(rng)};
    const CTransactionRef gone_alone{MakeTx(rng)};
    const std::vector<CTransactionRef> batch{gone_in_batch, kept};
    h.peerman->RelayTransactionBatch(batch);
    h.peerman->RelayTransaction(gone_alone->GetId());
    BOOST_CHECK_EQUAL(h.peerman->GetTxRelayIndexSizeForTest(), 1U);

    clock.Set(1'000'100ms);
    BOOST_CHECK_EQUAL(h.SendAll().at(peer.GetId()).Total(), 0U);
}

// A peer's V2 known block, once recorded, must not keep every later SendMessages
// waiting for cs_main. A new known block still has to be recorded under it.
BOOST_AUTO_TEST_CASE(send_messages_takes_cs_main_only_for_a_new_v2_known_block) {
    auto &chainman = static_cast<TestChainstateManager &>(*m_node.chainman);
    chainman.JumpOutOfIbd();
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{1'000'001ms};
    PeerManager::Options opts;
    opts.txrelay_tick = 10ms;
    RelayHarness h{m_node, opts};
    CNode &peer = h.AddPeer(ConnectionType::OUTBOUND_FULL_RELAY);
    BOOST_CHECK(h.peerman->SendMessages(h.config, &peer));
    h.Drain(peer);

    // Whether SendMessages finishes while another thread holds cs_main.
    auto finishes_while_cs_main_is_held = [&] {
        std::promise<void> held;
        std::atomic<bool> finished{false};
        bool held_until_finished{false};
        std::thread holder{[&] {
            LOCK(cs_main);
            held.set_value();
            const auto give_up{std::chrono::steady_clock::now() + 1500ms};
            while (!finished && std::chrono::steady_clock::now() < give_up) {
                std::this_thread::sleep_for(1ms);
            }
            held_until_finished = finished;
        }};
        held.get_future().wait();
        BOOST_CHECK(h.peerman->SendMessages(h.config, &peer));
        finished = true;
        holder.join();
        return held_until_finished;
    };

    // A real block, because until a peer has one the sendheaders negotiation
    // takes cs_main on every pass by itself. That needs a second pass to finish.
    const BlockHash first{
        WITH_LOCK(cs_main, return chainman.ActiveTip()->GetBlockHash())};
    h.peerman->UnitTestRecordPeerKnownBlock(peer.GetId(), first);
    BOOST_CHECK(h.peerman->SendMessages(h.config, &peer));
    BOOST_CHECK(h.peerman->SendMessages(h.config, &peer));
    BOOST_CHECK(finishes_while_cs_main_is_held());

    // A different block waits for the lock, then the next pass is free again.
    const BlockHash second{uint256{0x72}};
    h.peerman->UnitTestRecordPeerKnownBlock(peer.GetId(), second);
    BOOST_CHECK(!finishes_while_cs_main_is_held());
    BOOST_CHECK(finishes_while_cs_main_is_held());
}

BOOST_AUTO_TEST_CASE(shortid_buckets_keep_every_colliding_transaction) {
    using txrelay::TxRelayIndex;
    FastRandomContext rng{true};
    const auto key{txrelay::MakeEpochKey(BlockHash{rng.rand256()}, 100)};

    // One-bit short ids force collisions.
    TxRelayIndex index{/*shortid_bits=*/1};
    index.SetEpoch(key, [] { return TxRelayIndex::Snapshot{}; });
    std::map<uint64_t, std::set<TxId>> expected;
    const auto check = [&] {
        for (uint64_t id = 0; id < 2; ++id) {
            std::vector<TxId> found;
            const auto lookup{index.Find(key.epoch_id, id, &found)};
            BOOST_CHECK(lookup == (expected[id].empty()
                                       ? TxRelayIndex::Lookup::MISSING
                                       : TxRelayIndex::Lookup::HAVE));
            BOOST_CHECK_EQUAL(found.size(), expected[id].size());
            BOOST_CHECK(std::set<TxId>(found.begin(), found.end()) ==
                        expected[id]);
        }
    };

    std::vector<TxId> txids;
    for (int i = 0; i < 12; ++i) {
        const TxId txid{rng.rand256()};
        txids.push_back(txid);
        index.Add(txid, std::chrono::microseconds{i});
        expected[index.ShortId(key, txid)].insert(txid);
        check();
    }
    BOOST_CHECK(index.Collisions() > 0);

    // Removing from the front, middle and end of each bucket keeps the others,
    // down to and past a single transaction, and a duplicate add changes nothing.
    index.Add(txids[0], std::chrono::microseconds{20});
    check();
    for (const size_t i : {0, 11, 5, 1, 10, 2, 9, 3, 8, 4, 7, 6}) {
        index.Remove(txids[i]);
        expected[index.ShortId(key, txids[i])].erase(txids[i]);
        check();
    }
    BOOST_CHECK_EQUAL(index.Size(), 0U);
}

BOOST_AUTO_TEST_CASE(recon_window_pinned_index_matches_scan) {
    using Index = txrelay::TxRelayIndex;
    using Clock = Index::Clock;
    FastRandomContext rng{true};
    Index index;
    auto epoch = txrelay::MakeEpochKey(BlockHash{rng.rand256()}, 1);
    std::vector<TxId> ids;
    std::set<TxId> active;
    Index::Snapshot initial;
    for (int i = 0; i < 6000; ++i) {
        ids.emplace_back(rng.rand256());
        active.insert(ids.back());
        initial.emplace_back(ids.back(), Clock{i});
    }
    index.SetEpoch(epoch, [&] { return initial; });
    auto check = [&](Clock since, Clock until) {
        auto expected = index.AdmittedSince(since, until);
        std::sort(expected.begin(), expected.end());
        const auto pinned = index.PinAdmittedSince(since, until);
        const auto actual = PinnedWindowIds(*pinned);
        BOOST_CHECK_EQUAL_COLLECTIONS(actual.begin(), actual.end(),
                                      expected.begin(), expected.end());
        return pinned;
    };
    const auto old = check(Clock{0}, Clock{6000});
    const auto old_ids = PinnedWindowIds(*old);
    Clock now{6000};
    for (int step = 0; step < 500; ++step) {
        const auto &id = ids[rng.randrange(ids.size())];
        if (step % 3 == 0) {
            index.Remove(id);
            active.erase(id);
        } else {
            index.Add(id, now);
            active.insert(id);
        }
        now += Clock{int64_t(rng.randrange(4))};
        check(Clock{step / 3}, now - Clock{100});
        if (step % 37 == 0) {
            index.PruneWindow(Clock{step / 4});
            check(Clock{0}, now); // Backwards cutoff rebuild.
        }
        if (step % 53 == 0) {
            epoch = txrelay::MakeEpochKey(BlockHash{rng.rand256()}, step + 2);
            Index::Snapshot live;
            for (const auto &txid : active)
                live.emplace_back(txid, now);
            index.SetEpoch(epoch, [&] { return live; });
            check(Clock{0}, now + Clock{1});
        }
    }
    const auto still_old = PinnedWindowIds(*old);
    BOOST_CHECK_EQUAL_COLLECTIONS(still_old.begin(), still_old.end(),
                                  old_ids.begin(), old_ids.end());
    check(now, now);
    check(now, Clock{0});
    // Preserve legacy reverse-scan semantics on backwards admission time.
    index.Add(TxId{rng.rand256()}, Clock{-1});
    check(Clock{0}, now + Clock{1});
    index.PruneWindow(now + Clock{10});
    check(Clock{-10}, now + Clock{10});
    // After the inverted edge is pruned, normal incremental queries resume.
    index.Add(TxId{rng.rand256()}, now + Clock{11});
    check(now, now + Clock{12});
}

BOOST_AUTO_TEST_CASE(recon_window_cap_follows_live_membership) {
    using Index = txrelay::TxRelayIndex;
    using Clock = Index::Clock;
    FastRandomContext rng{true};
    Index index;
    const auto epoch = txrelay::MakeEpochKey(BlockHash{rng.rand256()}, 1);
    Index::Snapshot initial;
    for (int i = 0; i < 7000; ++i)
        initial.emplace_back(TxId{rng.rand256()}, Clock{i});
    index.SetEpoch(epoch, [&] { return initial; });
    auto expected = index.AdmittedSince(Clock{0}, Clock{7000});
    std::sort(expected.begin(), expected.end());
    // Lagging removal callbacks: low IDs must not consume the cap before
    // filtering by the current live mempool view.
    std::set<TxId> live(expected.begin() + 1500, expected.end());
    expected.erase(expected.begin(), expected.begin() + 1500);
    expected.resize(4096);
    const auto pinned = index.PinAdmittedSince(Clock{0}, Clock{7000});
    // Force real short-id collisions too; pinning must retain every full ID.
    Index colliding{4};
    colliding.SetEpoch(epoch, [&] {
        return Index::Snapshot(initial.begin(), initial.begin() + 50);
    });
    auto collision_expected = colliding.AdmittedSince(Clock{0}, Clock{7000});
    std::sort(collision_expected.begin(), collision_expected.end());
    const auto collision_actual =
        PinnedWindowIds(*colliding.PinAdmittedSince(Clock{0}, Clock{7000}));
    BOOST_CHECK_EQUAL_COLLECTIONS(
        collision_actual.begin(), collision_actual.end(),
        collision_expected.begin(), collision_expected.end());
    node::MempoolSnapshotTree live_builder;
    for (const auto &id : live) {
        node::MempoolEntrySnapshot entry{};
        entry.txid = id;
        BOOST_REQUIRE(live_builder.insert(
            RCUPtr<node::ImmutableMempoolEntry>::make(std::move(entry))));
    }
    const auto live_view = std::make_shared<const node::MempoolSnapshotTree>(
        std::move(live_builder));
    node::MempoolSnapshotTree next_live(
        *live_view, node::MempoolSnapshotTree::ImmutableSnapshotTag{});
    std::promise<void> start_writer, first_mutation;
    auto start = start_writer.get_future();
    auto mutated = first_mutation.get_future();
    std::thread writer([&] {
        start.wait();
        for (size_t i = 0; i < 64; ++i) {
            index.Remove(expected[i]);
            next_live.remove(Uint256RadixKey(expected[i]));
            if (i == 0) first_mutation.set_value();
        }
        // Signal above happens before TLS teardown, which itself can wait
        // for the reader's RCU section. Join only after traversal completes.
    });
    std::vector<TxId> actual;
    bool started{false};
    bool mutation_observed{false};
    pinned->forEachLeaf([&](const auto &candidate) {
        if (!started) {
            started = true;
            start_writer.set_value();
            mutation_observed =
                mutated.wait_for(1s) == std::future_status::ready;
            // A regression must release this guard before joining a writer
            // that could itself be blocked by an incorrect grace-period wait.
            if (!mutation_observed) return false;
        }
        const auto entry =
            live_view->getWithinReadSection(Uint256RadixKey(candidate->txid));
        if (entry) actual.push_back(candidate->txid);
        return actual.size() < 4096;
    });
    if (!started) start_writer.set_value();
    writer.join();
    BOOST_CHECK(started);
    BOOST_CHECK(mutation_observed);
    BOOST_CHECK_EQUAL_COLLECTIONS(actual.begin(), actual.end(),
                                  expected.begin(), expected.end());
    auto roots_and_buckets = [&](const std::vector<TxId> &selected) {
        std::vector<lotus::v2::TxIdentityPair> pairs;
        std::array<std::pair<uint32_t, uint64_t>, 16> buckets{};
        for (const auto &id : selected) {
            lotus::v2::TxIdentityPair pair{};
            std::copy(id.begin(), id.end(), pair.tx_id.begin());
            std::copy(id.begin(), id.end(), pair.tx_hash.begin());
            pairs.push_back(pair);
            auto &bucket = buckets[lotus::v2::net::GetMerklixBucketIndex(id)];
            ++bucket.first;
            bucket.second ^= index.ShortId(epoch, id);
        }
        return std::make_pair(lotus::v2::BuildTxSubtreeA(pairs), buckets);
    };
    BOOST_CHECK(roots_and_buckets(actual) == roots_and_buckets(expected));
}

BOOST_AUTO_TEST_CASE(shortid_epoch_rebuild_preserves_mutations) {
    using txrelay::TxRelayIndex;
    FastRandomContext rng{true};
    const auto key1{txrelay::MakeEpochKey(BlockHash{rng.rand256()}, 100)};
    const auto key2{txrelay::MakeEpochKey(BlockHash{rng.rand256()}, 101)};
    const auto key3{txrelay::MakeEpochKey(BlockHash{rng.rand256()}, 102)};
    const TxId removed{rng.rand256()}, retained{rng.rand256()},
        added{rng.rand256()};
    const TxRelayIndex::Clock time{1'000'000};
    const TxRelayIndex::Snapshot stale{{removed, time}, {retained, time}};
    TxRelayIndex index;
    index.SetEpoch(key1, [&] { return stale; });
    index.SetEpoch(key2, [&] {
        // Deliberately mutate after taking a stale snapshot: these events
        // must also survive the index being built outside its mutex.
        index.Add(added, time);
        index.Remove(removed);
        return stale;
    });
    BOOST_CHECK(index.Current() == key2);
    BOOST_CHECK_EQUAL(index.Size(), 2U);
    BOOST_CHECK(index.Find(key2.epoch_id, index.ShortId(key2, added)) ==
                TxRelayIndex::Lookup::HAVE);
    BOOST_CHECK(index.Find(key2.epoch_id, index.ShortId(key2, removed)) ==
                TxRelayIndex::Lookup::MISSING);
    BOOST_CHECK(index.Find(key2.epoch_id, index.ShortId(key2, retained)) ==
                TxRelayIndex::Lookup::HAVE);

    // A journal overflow abandons one bounded attempt, keeping the complete
    // current epoch; the next update can retry without an internal spin.
    index.SetEpoch(key3, [&] {
        for (size_t i = 0; i < 65'537; ++i) {
            index.Add(added, time);
        }
        return stale;
    });
    BOOST_CHECK(index.Current() == key2);
    index.SetEpoch(key3, [&] {
        return TxRelayIndex::Snapshot{{retained, time}, {added, time}};
    });
    BOOST_CHECK(index.Current() == key3);
    BOOST_CHECK_EQUAL(index.Size(), 2U);

    // Snapshot failure must stop journaling and allow a later rebuild.
    BOOST_CHECK_THROW(index.SetEpoch(key1,
                                     []() -> TxRelayIndex::Snapshot {
                                         throw std::runtime_error(
                                             "snapshot failure");
                                     }),
                      std::runtime_error);
    BOOST_CHECK(index.Current() == key3);
    index.SetEpoch(key1, [&] {
        return TxRelayIndex::Snapshot{{retained, time}, {added, time}};
    });
    BOOST_CHECK(index.Current() == key1);

    TxRelayIndex initial;
    initial.SetEpoch(key1, [&] {
        initial.Add(added, time);
        return stale;
    });
    BOOST_CHECK_EQUAL(initial.Size(), 3U);
    BOOST_CHECK_EQUAL(initial.AdmittedSince(TxRelayIndex::Clock{0}).size(), 3U);
}

BOOST_AUTO_TEST_CASE(invshort_negotiation_and_announcements) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{5'000'000ms};
    auto &chainman{static_cast<TestChainstateManager &>(*m_node.chainman)};
    chainman.JumpOutOfIbd();
    RelayHarness h{m_node, PeerManager::Options{}};
    CNode &stock = h.AddPeer();
    CNode &nucleation = h.AddPeer();
    // Our sendinvshort went out after verack (to both peers).
    // Only the second peer offers short ids.
    {
        DataStream offer{};
        offer << txrelay::SENDINVSHORT_VERSION
              << uint64_t{txrelay::TXRELAY_INVSHORT | (1ULL << 40)};
        std::atomic<bool> interrupt{false};
        h.peerman->ProcessMessage(h.config, nucleation,
                                  NetMsgType::SENDINVSHORT, offer, NodeClock::time_point{},
                                  interrupt);
    }
    h.SendAll();

    FastRandomContext rng{true};
    auto tx{MakeTx(rng)};
    AddToMempool(m_node, tx);
    h.peerman->RelayTransaction(tx->GetId());
    clock.Set(5'000'010ms);
    auto sent{h.SendAll()};
    // The stock peer gets an ordinary INV, the other a short id under the
    // current tip's epoch key.
    BOOST_REQUIRE_EQUAL(sent[stock.GetId()].inv_txids.size(), 1U);
    BOOST_CHECK(sent[stock.GetId()].short_ids.empty());
    BOOST_CHECK(sent[nucleation.GetId()].inv_txids.empty());
    BOOST_REQUIRE_EQUAL(sent[nucleation.GetId()].short_ids.size(), 1U);
    const auto [epoch_id, sid] = sent[nucleation.GetId()].short_ids[0];
    const auto tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    const auto key{txrelay::MakeEpochKey(tip->GetBlockHash(), tip->nHeight)};
    BOOST_CHECK(epoch_id == key.epoch_id);
    BOOST_CHECK_EQUAL(sid,
                      txrelay::ComputeShortId(key.k0, key.k1, tx->GetId()));
    // 8 bytes on the wire, against 36 for an INV entry.
    BOOST_CHECK_EQUAL(sizeof(sid), 8U);

    // Announcements back: a short id we have marks the peer as knowing it
    // (no request); one we lack is requested by getshorttx under its epoch.
    auto missing{MakeTx(rng)};
    {
        DataStream ann{};
        ann << key.epoch_id
            << std::vector<uint64_t>{
                   sid,
                   txrelay::ComputeShortId(key.k0, key.k1, missing->GetId())};
        std::atomic<bool> interrupt{false};
        h.peerman->ProcessMessage(h.config, nucleation, NetMsgType::INVSHORT,
                                  ann, NodeClock::time_point{}, interrupt);
    }
    sent = h.SendAll();
    BOOST_REQUIRE_EQUAL(sent[nucleation.GetId()].short_requests.size(), 1U);
    const auto &req{sent[nucleation.GetId()].short_requests[0]};
    BOOST_CHECK(req.context_id == key.epoch_id);
    BOOST_CHECK_EQUAL(req.salt_k0, key.k0);
    BOOST_CHECK_EQUAL(req.salt_k1, key.k1);
    BOOST_REQUIRE_EQUAL(req.short_ids.size(), 1U);
    BOOST_CHECK_EQUAL(req.short_ids[0], txrelay::ComputeShortId(
                                            key.k0, key.k1, missing->GetId()));
    // Not requested twice while in flight.
    sent = h.SendAll();
    BOOST_CHECK(sent[nucleation.GetId()].short_requests.empty());

    // The peer serves our short ids from the index (getshorttx under the
    // relay epoch), answering with the body.
    {
        lotus::v2::net::ShortTxRequest ask;
        ask.scope = uint8_t(lotus::v2::net::ReconScope::LIVE_MEMPOOL);
        ask.context_id = key.epoch_id;
        ask.salt_k0 = key.k0;
        ask.salt_k1 = key.k1;
        ask.short_ids = {sid};
        DataStream ss{};
        ss << ask;
        std::atomic<bool> interrupt{false};
        h.peerman->ProcessMessage(h.config, nucleation, NetMsgType::GETSHORTTX,
                                  ss, NodeClock::time_point{}, interrupt);
    }
    sent = h.SendAll();
    BOOST_REQUIRE_EQUAL(sent[nucleation.GetId()].shorttx_txids.size(), 1U);
    BOOST_CHECK(sent[nucleation.GetId()].shorttx_txids[0] == tx->GetId());

    // Without negotiation, invshort is ignored (no request).
    {
        DataStream ann{};
        ann << key.epoch_id << std::vector<uint64_t>{12345};
        std::atomic<bool> interrupt{false};
        h.peerman->ProcessMessage(h.config, stock, NetMsgType::INVSHORT, ann,
                                  NodeClock::time_point{}, interrupt);
    }
    sent = h.SendAll();
    BOOST_CHECK(sent[stock.GetId()].short_requests.empty());
    chainman.ResetIbd();
}

BOOST_AUTO_TEST_CASE(shorttx_fetch_publishes_unbroadcast_batch) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{5'500'000ms};
    auto &chainman{static_cast<TestChainstateManager &>(*m_node.chainman)};
    chainman.JumpOutOfIbd();
    RelayHarness h{m_node, PeerManager::Options{}};
    CNode &peer = h.AddPeer();
    std::atomic<bool> interrupt{false};
    DataStream offer{};
    offer << txrelay::SENDINVSHORT_VERSION << uint64_t{txrelay::TXRELAY_INVSHORT};
    h.peerman->ProcessMessage(h.config, peer, NetMsgType::SENDINVSHORT,
                              offer, NodeClock::time_point{}, interrupt);
    h.SendAll();

    FastRandomContext rng{true};
    std::vector<CTransactionRef> txs;
    for (size_t i = 0; i < 3; ++i) {
        txs.push_back(MakeTx(rng));
        AddToMempool(m_node, txs.back(), /*local=*/true);
        h.peerman->RelayTransaction(txs.back()->GetId());
    }
    clock.Set(5'500'010ms);
    h.SendAll();
    const auto tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    const auto key{txrelay::MakeEpochKey(tip->GetBlockHash(), tip->nHeight)};
    lotus::v2::net::ShortTxRequest ask;
    ask.scope = uint8_t(lotus::v2::net::ReconScope::LIVE_MEMPOOL);
    ask.context_id = key.epoch_id;
    ask.salt_k0 = key.k0;
    ask.salt_k1 = key.k1;
    for (const auto &tx : txs) {
        ask.short_ids.push_back(txrelay::ComputeShortId(key.k0, key.k1, tx->GetId()));
    }
    const auto before{node::GetGlobalSnapshotPublisher().Load()};
    BOOST_REQUIRE(before && before->entry_tree);
    BOOST_REQUIRE_EQUAL(before->unbroadcast_count, txs.size());
    before->EnsureMiningTemplate();
    const auto before_template{before->mining_template.template_id};
    auto fetch = [&] {
        DataStream request{};
        request << ask;
        h.peerman->ProcessMessage(h.config, peer, NetMsgType::GETSHORTTX,
                                  request, NodeClock::time_point{}, interrupt);
        return h.Drain(peer).shorttx_txids;
    };
    const auto fetched{fetch()};
    BOOST_REQUIRE_EQUAL(fetched.size(), txs.size());
    const auto after{node::GetGlobalSnapshotPublisher().Load()};
    BOOST_REQUIRE(after && after->entry_tree);
    // Clearing unbroadcast publishes one snapshot. This patch's clone does
    // not carry the previous template, so the publish allocates one new id.
    // Tip, size, and transactions_updated stay unchanged.
    BOOST_CHECK(after.get() != before.get());
    BOOST_CHECK_EQUAL(after->transactions_updated, before->transactions_updated);
    after->EnsureMiningTemplate();
    BOOST_CHECK_EQUAL(after->mining_template.template_id, before_template + 1);
    BOOST_CHECK_EQUAL(after->unbroadcast_count, 0U);
    BOOST_CHECK_EQUAL(after->mempool_size, before->mempool_size);
    for (size_t i = 0; i < txs.size(); ++i) {
        BOOST_CHECK(fetched[i] == txs[i]->GetId());
        const auto old_entry{before->entry_tree->get(Uint256RadixKey(txs[i]->GetId()))};
        const auto new_entry{after->entry_tree->get(Uint256RadixKey(txs[i]->GetId()))};
        BOOST_REQUIRE(old_entry && new_entry);
        BOOST_CHECK(old_entry->entry.unbroadcast);
        BOOST_CHECK(!new_entry->entry.unbroadcast);
    }
    // Fetching the same bodies again must not publish an unchanged snapshot.
    BOOST_CHECK(fetch() == fetched);
    BOOST_CHECK(node::GetGlobalSnapshotPublisher().Load().get() == after.get());
    BOOST_CHECK_EQUAL(after->mining_template.template_id, before_template + 1);
    chainman.ResetIbd();
}

BOOST_AUTO_TEST_CASE(reconciliation_round_robin) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto &chainman{static_cast<TestChainstateManager &>(*m_node.chainman)};
    chainman.JumpOutOfIbd();
    MockTick clock{6'000'000ms};
    PeerManager::Options opts;
    opts.txrecon_interval = 250ms;
    RelayHarness h{m_node, opts};
    // Three peers: two negotiate reconciliation, one only short ids.
    std::vector<CNode *> peers;
    const uint64_t flags[]{txrelay::TXRELAY_INVSHORT | txrelay::TXRELAY_RECON,
                           txrelay::TXRELAY_INVSHORT,
                           txrelay::TXRELAY_INVSHORT | txrelay::TXRELAY_RECON};
    for (const uint64_t f : flags) {
        CNode &node{h.AddPeer()};
        DataStream offer{};
        offer << txrelay::SENDINVSHORT_VERSION << f;
        std::atomic<bool> interrupt{false};
        h.peerman->ProcessMessage(h.config, node, NetMsgType::SENDINVSHORT,
                                  offer, NodeClock::time_point{}, interrupt);
        peers.push_back(&node);
    }
    FastRandomContext rng{true};
    auto tx{MakeTx(rng)};
    const auto t0{GetTime<std::chrono::seconds>()};
    SetMockTime(t0);
    AddToMempool(m_node, tx);
    h.peerman->RelayTransaction(tx->GetId());
    // The newest two intervals are left out of the summary: be past them.
    SetMockTime(t0 + 1s);

    // One round per interval, alternating between the two that negotiated.
    std::vector<NodeId> order;
    auto ms{6'000'000ms};
    for (int round = 0; round < 6; ++round) {
        clock.Set(ms += 250ms);
        auto sent{h.SendAll()};
        for (const auto &[id, s] : sent) {
            BOOST_CHECK_LE(s.summaries.size(), 1U);
            if (!s.summaries.empty()) {
                order.push_back(id);
                const auto &summary{s.summaries[0]};
                BOOST_CHECK_EQUAL(
                    summary.scope,
                    uint8_t(lotus::v2::net::ReconScope::LIVE_MEMPOOL));
                // The window holds the relayed transaction.
                uint32_t count{0};
                for (const auto &b : summary.buckets) {
                    count += b.count;
                }
                BOOST_CHECK_EQUAL(count, 1U);
            }
        }
        // Within the interval: no second round.
        clock.Set(ms + 100ms);
        for (const auto &[id, s] : h.SendAll()) {
            BOOST_CHECK(s.summaries.empty());
        }
    }
    BOOST_REQUIRE_EQUAL(order.size(), 6U);
    for (size_t i = 0; i < order.size(); ++i) {
        BOOST_CHECK_EQUAL(order[i], peers[i % 2 ? 2 : 0]->GetId());
    }
    SetMockTime(0);
    chainman.ResetIbd();
}

BOOST_AUTO_TEST_CASE(stock_peer_does_not_support_private_relay) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{8'000'000ms};
    struct ResetArgs {
        ~ResetArgs() { gArgs.ClearForcedArg("-highbandwidthtx"); }
    } reset_args;
    gArgs.ForceSetArg("-highbandwidthtx", "1");
    PeerManager::Options opts;
    opts.txrelay_push_hb = true;
    RelayHarness h{m_node, opts};
    CNode &stock{h.AddPeer()};
    // Ordinary Bitcoin compact-block negotiation does not negotiate Lotus
    // sealed headers or unsolicited shorttx messages.
    stock.m_bip152_highbandwidth_to = true;
    stock.m_bip152_highbandwidth_from = true;
    BOOST_CHECK(!h.peerman->GetV2ProtocolHandler()
                     ->IsHighBandwidthShortTxPeer(stock.GetId()));
    h.SendAll();
    FastRandomContext rng{true};
    std::vector<CTransactionRef> txs;
    for (int i = 0; i < 20; ++i) {
        txs.push_back(MakeTx(rng));
        AddToMempool(m_node, txs.back());
    }
    h.peerman->RelayTransactionBatch(txs);
    clock.Set(8'000'010ms);
    const Sent sent{h.SendAll()[stock.GetId()]};
    BOOST_CHECK(sent.shorttx_txids.empty());
    BOOST_CHECK_EQUAL(sent.inv_txids.size(), 20U);
}

BOOST_AUTO_TEST_CASE(private_relay_requires_explicit_remote_offer) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    struct ResetArgs {
        ~ResetArgs() { gArgs.ClearForcedArg("-highbandwidthtx"); }
    } reset_args;
    gArgs.ForceSetArg("-highbandwidthtx", "1");
    MockTick clock{9'000'000ms};
    PeerManager::Options opts;
    opts.txrelay_push_hb = true;
    RelayHarness h{m_node, opts};
    CNode &stock{h.AddPeer()};
    CNode &short_only{h.AddPeer()};
    CNode &capable{h.AddPeer()};
    CNode &block_only{h.AddPeer(ConnectionType::BLOCK_RELAY)};
    auto offer = [&](CNode &node, uint64_t flags) {
        DataStream message{};
        message << txrelay::SENDINVSHORT_VERSION << flags;
        std::atomic<bool> interrupt{false};
        h.peerman->ProcessMessage(h.config, node, NetMsgType::SENDINVSHORT,
                                  message, NodeClock::time_point{}, interrupt);
    };
    offer(short_only, txrelay::TXRELAY_INVSHORT | (1ULL << 40));
    offer(capable, txrelay::TXRELAY_HIGH_BANDWIDTH | (1ULL << 40));
    offer(block_only, txrelay::TXRELAY_HIGH_BANDWIDTH);
    auto *handler{h.peerman->GetV2ProtocolHandler()};
    BOOST_CHECK(!handler->IsHighBandwidthShortTxPeer(stock.GetId()));
    BOOST_CHECK(!handler->IsHighBandwidthShortTxPeer(short_only.GetId()));
    BOOST_CHECK(handler->IsHighBandwidthShortTxPeer(capable.GetId()));
    BOOST_CHECK(!handler->IsHighBandwidthShortTxPeer(block_only.GetId()));
    h.SendAll();
    FastRandomContext rng{true};
    std::vector<CTransactionRef> txs;
    for (int i = 0; i < 20; ++i) {
        txs.push_back(MakeTx(rng));
        AddToMempool(m_node, txs.back());
    }
    h.peerman->RelayTransactionBatch(txs);
    clock.Set(9'000'010ms);
    auto sent{h.SendAll()};
    BOOST_CHECK_EQUAL(sent[stock.GetId()].inv_txids.size(), 20U);
    BOOST_CHECK(sent[stock.GetId()].shorttx_txids.empty());
    BOOST_CHECK_EQUAL(sent[short_only.GetId()].short_ids.size(), 20U);
    BOOST_CHECK(sent[short_only.GetId()].shorttx_txids.empty());
    BOOST_CHECK_EQUAL(sent[capable.GetId()].shorttx_txids.size(), 20U);
    BOOST_CHECK_EQUAL(sent[block_only.GetId()].Total(), 0U);
    // Unknown flags neither enable the private path nor preserve an earlier
    // offer when its explicit high-bandwidth bit is removed.
    offer(capable, uint64_t{1} << 40);
    BOOST_CHECK(!handler->IsHighBandwidthShortTxPeer(capable.GetId()));
    offer(capable, txrelay::TXRELAY_HIGH_BANDWIDTH);
    BOOST_CHECK(handler->IsHighBandwidthShortTxPeer(capable.GetId()));
    // FinalizeNode cleanup is checked by the sealed-header integration test;
    // another connection to the same implementation still needs its own offer.
    CNode &reconnected{h.AddPeer()};
    BOOST_CHECK(!handler->IsHighBandwidthShortTxPeer(reconnected.GetId()));
}

BOOST_AUTO_TEST_CASE(private_relay_local_willingness_and_disabled_shortids) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    struct ResetArgs {
        ~ResetArgs() { gArgs.ClearForcedArg("-highbandwidthtx"); }
    } reset_args;
    for (const bool willing : {false, true}) {
        gArgs.ForceSetArg("-highbandwidthtx", willing ? "1" : "0");
        PeerManager::Options opts;
        opts.txrelay_shortids = false;
        RelayHarness h{m_node, opts};
        CNode &peer{h.AddPeer()};
        DataStream offer{};
        offer << txrelay::SENDINVSHORT_VERSION
              << uint64_t{txrelay::TXRELAY_HIGH_BANDWIDTH};
        std::atomic<bool> interrupt{false};
        h.peerman->ProcessMessage(h.config, peer, NetMsgType::SENDINVSHORT,
                                  offer, NodeClock::time_point{}, interrupt);
        BOOST_CHECK_EQUAL(h.peerman->GetV2ProtocolHandler()
                              ->IsHighBandwidthShortTxPeer(peer.GetId()),
                          willing);
    }
}

BOOST_AUTO_TEST_CASE(no_body_push_by_default) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    struct ResetArgs {
        ~ResetArgs() { gArgs.ClearForcedArg("-highbandwidthtx"); }
    } reset_args;
    gArgs.ForceSetArg("-highbandwidthtx", "1");
    FastRandomContext rng{true};
    for (const bool push : {false, true}) {
        MockTick clock{7'000'000ms};
        PeerManager::Options opts;
        opts.txrelay_push_hb = push;
        RelayHarness h{m_node, opts};
        CNode &peer{h.AddPeer()};
        DataStream offer{};
        offer << txrelay::SENDINVSHORT_VERSION
              << uint64_t{txrelay::TXRELAY_HIGH_BANDWIDTH};
        std::atomic<bool> interrupt{false};
        h.peerman->ProcessMessage(h.config, peer, NetMsgType::SENDINVSHORT,
                                  offer, NodeClock::time_point{}, interrupt);
        h.SendAll();
        std::vector<CTransactionRef> txs;
        for (int i = 0; i < 20; ++i) {
            txs.push_back(MakeTx(rng));
            AddToMempool(m_node, txs.back());
        }
        h.peerman->RelayTransactionBatch(txs);
        clock.Set(7'000'010ms);
        const Sent sent{h.SendAll()[peer.GetId()]};
        // A high-bandwidth peer gets bodies only with -txrelaypushhb.
        BOOST_CHECK_EQUAL(sent.shorttx_txids.size(), push ? 20U : 0U);
        BOOST_CHECK_EQUAL(sent.inv_txids.size(), push ? 0U : 20U);
    }
}

BOOST_AUTO_TEST_CASE(txrelay_index_lookups_stay_coherent_during_rotation) {
    // A stable transaction stays findable under the current or previous epoch
    // while another thread churns entries and rotates epochs underneath readers.
    using txrelay::TxRelayIndex;
    TxRelayIndex index{/*shortid_bits=*/32};
    const TxId stable{uint256::ONE};
    FastRandomContext rng{/*fDeterministic=*/true};
    const auto epoch_key{[](uint64_t height) {
        return txrelay::MakeEpochKey(BlockHash{ArithToUint256(height + 1)},
                                     height);
    }};
    const auto mempool{[&] {
        TxRelayIndex::Snapshot txs;
        txs.emplace_back(stable, TxRelayIndex::Clock{});
        return txs;
    }};
    index.SetEpoch(epoch_key(0), mempool);

    std::atomic<bool> stop{false};
    std::atomic<size_t> failures{0};
    std::vector<std::thread> readers;
    for (int t = 0; t < 4; ++t) {
        readers.emplace_back([&] {
            while (!stop.load(std::memory_order_relaxed)) {
                const auto epochs{index.Epochs()};
                if (epochs.empty()) {
                    failures.fetch_add(1, std::memory_order_relaxed);
                }
                for (const auto &key : epochs) {
                    std::vector<TxId> found;
                    // An epoch can rotate out between the two calls, but it can
                    // never hold the stable transaction under a wrong bucket.
                    const auto lookup{index.Find(
                        key.epoch_id, index.ShortId(key, stable), &found)};
                    if (lookup == TxRelayIndex::Lookup::MISSING ||
                        (lookup == TxRelayIndex::Lookup::HAVE &&
                         std::find(found.begin(), found.end(), stable) ==
                             found.end())) {
                        failures.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                (void)index.Size();
            }
        });
    }

    for (uint64_t round = 1; round <= 64; ++round) {
        std::vector<TxId> churn;
        for (int i = 0; i < 64; ++i) {
            churn.emplace_back(rng.rand256());
            index.Add(churn.back(), TxRelayIndex::Clock{});
        }
        index.SetEpoch(epoch_key(round), mempool);
        for (const auto &txid : churn) {
            index.Remove(txid);
        }
    }
    stop.store(true, std::memory_order_relaxed);
    for (auto &reader : readers) {
        reader.join();
    }
    BOOST_CHECK_EQUAL(failures.load(), 0U);
    BOOST_CHECK_EQUAL(index.Size(), 1U);
}

BOOST_AUTO_TEST_CASE(txrelay_index_add_batch_matches_single_adds) {
    using txrelay::TxRelayIndex;
    const auto key{txrelay::MakeEpochKey(BlockHash{uint256::ONE}, 1)};
    TxRelayIndex batched{/*shortid_bits=*/32};
    TxRelayIndex single{/*shortid_bits=*/32};
    batched.SetEpoch(key, [] { return TxRelayIndex::Snapshot{}; });
    single.SetEpoch(key, [] { return TxRelayIndex::Snapshot{}; });

    std::vector<CTransactionRef> txs;
    for (uint32_t i = 0; i < 16; ++i) {
        CMutableTransaction mtx;
        mtx.nLockTime = i;
        txs.push_back(MakeTransactionRef(mtx));
    }
    // A null slot is skipped, and a repeat doesn't count twice.
    txs.push_back(nullptr);
    txs.push_back(txs[0]);
    batched.AddBatch(txs, TxRelayIndex::Clock{});
    batched.AddBatch({}, TxRelayIndex::Clock{});
    for (const auto &tx : txs) {
        if (tx) single.Add(tx->GetId(), TxRelayIndex::Clock{});
    }
    BOOST_CHECK_EQUAL(batched.Size(), 16U);
    BOOST_CHECK_EQUAL(batched.Size(), single.Size());
    for (const auto &tx : txs) {
        if (!tx) continue;
        std::vector<TxId> found;
        BOOST_CHECK(batched.Find(key.epoch_id, batched.ShortId(key, tx->GetId()),
                                 &found) == TxRelayIndex::Lookup::HAVE);
        BOOST_CHECK(std::find(found.begin(), found.end(), tx->GetId()) !=
                    found.end());
    }
}

BOOST_AUTO_TEST_CASE(full_reconciliation_negotiation_preserves_old_peer) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto &chainman{static_cast<TestChainstateManager &>(*m_node.chainman)};
    chainman.JumpOutOfIbd();
    struct Reset { TestChainstateManager &chainman; ~Reset() { chainman.ResetIbd(); } } reset{chainman};
    MockTick clock{15'000'000ms};
    RelayHarness h{m_node, PeerManager::Options{}};
    auto &old_peer{h.AddPeer()}, &new_peer{h.AddPeer()};
    auto negotiate = [&](CNode &node, uint64_t flags) {
        DataStream stream;
        stream << txrelay::SENDINVSHORT_VERSION << flags;
        std::atomic<bool> interrupt{false};
        h.peerman->ProcessMessage(h.config, node, NetMsgType::SENDINVSHORT,
                                  stream, NodeClock::time_point{}, interrupt);
    };
    negotiate(old_peer, txrelay::TXRELAY_INVSHORT | txrelay::TXRELAY_RECON | (uint64_t{1} << 40));
    negotiate(new_peer, txrelay::TXRELAY_INVSHORT | txrelay::TXRELAY_RECON | txrelay::TXRELAY_FULL_MEMPOOL);
    const auto sent{h.SendAll()};
    BOOST_CHECK(sent.at(old_peer.GetId()).full_offers.empty());
    BOOST_REQUIRE_EQUAL(sent.at(new_peer.GetId()).full_offers.size(), 1U);
    BOOST_CHECK(sent.at(new_peer.GetId()).summaries.empty());
    // Unknown high flags are ignored by the old-style parser. No full-mode
    // wire is sent merely because another peer negotiated the new capability.
    clock.Set(15'000'250ms);
    BOOST_CHECK(h.SendAll().at(old_peer.GetId()).full_offers.empty());
}
BOOST_AUTO_TEST_CASE(full_reconciliation_owned_page_and_admission_outcome) {
    using namespace lotus::v2::net::fullrecon;
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto &chainman{static_cast<TestChainstateManager &>(*m_node.chainman)};
    chainman.JumpOutOfIbd();
    struct Reset { TestChainstateManager &chainman; ~Reset() { chainman.ResetIbd(); } } reset{chainman};
    MockTick clock{16'000'000ms};
    RelayHarness h{m_node, PeerManager::Options{}};
    auto &owner{h.AddPeer()}, &other{h.AddPeer()};
    h.SendAll();
    Manager manager{chainman, *m_node.mempool, *h.connman, *h.peerman};
    manager.SetPeer(owner.GetId(), true);
    manager.SetPeer(other.GetId(), true);
    FastRandomContext rng{uint256{0x9a}};
    const auto body{MakeTx(rng)};
    Snapshot remote{{body}, 1024 * 1024};
    Offer offer;
    offer.header.context = rng.rand256();
    {
        LOCK(cs_main);
        offer.anchor = chainman.ActiveTip()->GetBlockHash();
    }
    offer.root = remote.Root();
    offer.children = remote.Children(Prefix{});
    offer.sketch = remote.Sketch();
    DataStream offered;
    offered << offer;
    BOOST_CHECK(manager.Handle(owner, NetMsgType::MERKLIXSYNC, offered, 10s));
    const auto waiting{manager.Tick(owner, 16'000'000ms)};
    BOOST_REQUIRE(waiting);
    BOOST_CHECK(*waiting == 16'005'000ms);
    const auto outgoing{h.Drain(owner)};
    BOOST_REQUIRE_EQUAL(outgoing.full_requests.size(), 1U);
    const auto request{outgoing.full_requests.front()};
    BOOST_CHECK(request.work == Work::PAGE);
    Reply reply;
    reply.header = request.header;
    reply.request = request.request;
    reply.prefix = request.prefix;
    reply.work = request.work;
    reply.bodies = {body};
    // A genuine page on the wrong connection cannot acquire request ownership.
    DataStream wrong_peer;
    wrong_peer << reply;
    manager.Handle(other, NetMsgType::MERKLIXBUCK, wrong_peer, 11s);
    BOOST_CHECK_EQUAL(manager.GetStats().verified_bodies, 0U);
    DataStream wrong_request;
    ++reply.request;
    wrong_request << reply;
    manager.Handle(owner, NetMsgType::MERKLIXBUCK, wrong_request, 12s);
    BOOST_CHECK_EQUAL(manager.GetStats().verified_bodies, 0U);
    --reply.request;
    const auto owned_context{reply.header.context};
    reply.header.context = rng.rand256();
    DataStream wrong_context; wrong_context << reply;
    manager.Handle(owner, NetMsgType::MERKLIXBUCK, wrong_context, 12s);
    BOOST_CHECK_EQUAL(manager.GetStats().verified_bodies, 0U);
    reply.header.context = owned_context;
    const auto owned_prefix{reply.prefix};
    reply.prefix = Prefix{};
    // The owned request is a depth-four child; a root page may not retag it.
    BOOST_REQUIRE(owned_prefix.depth > 0);
    DataStream wrong_prefix; wrong_prefix << reply;
    manager.Handle(owner, NetMsgType::MERKLIXBUCK, wrong_prefix, 12s);
    BOOST_CHECK_EQUAL(manager.GetStats().verified_bodies, 0U);
    reply.prefix = owned_prefix;
    reply.bodies = {body, body};
    DataStream duplicate_identity; duplicate_identity << reply;
    manager.Handle(owner, NetMsgType::MERKLIXBUCK, duplicate_identity, 12s);
    BOOST_CHECK_EQUAL(manager.GetStats().verified_bodies, 0U);
    // Corrupt payload cannot satisfy the owned prefix's complete digest.
    const auto different{MakeTx(rng)};
    reply.bodies = {different};
    DataStream corrupt;
    corrupt << reply;
    manager.Handle(owner, NetMsgType::MERKLIXBUCK, corrupt, 13s);
    BOOST_CHECK_EQUAL(manager.GetStats().verified_bodies, 0U);
    reply.bodies = {body};
    DataStream correct;
    correct << reply;
    manager.Handle(owner, NetMsgType::MERKLIXBUCK, correct, 14s);
    BOOST_CHECK_EQUAL(manager.GetStats().verified_bodies, 1U);
    DataStream duplicate;
    duplicate << reply;
    manager.Handle(owner, NetMsgType::MERKLIXBUCK, duplicate, 15s);
    BOOST_CHECK_EQUAL(manager.GetStats().verified_bodies, 1U);
    clock.Set(16'000'250ms);
    const auto continuation{manager.Tick(owner, 16'000'250ms)};
    BOOST_REQUIRE(continuation);
    BOOST_CHECK(*continuation == 16'000'250ms);
    BOOST_CHECK_EQUAL(manager.GetStats().coverage_complete, 1U);
    const auto completion{h.Drain(owner)};
    BOOST_CHECK(std::any_of(completion.full_offers.begin(), completion.full_offers.end(),
        [&](const Offer &out) { return out.control == Control::DONE && out.header.context == offer.header.context; }));
    clock.Set(16'000'500ms);
    BOOST_CHECK(!manager.Tick(owner, 16'000'500ms));
    // Unfunded synthetic body is NOT accepted simply because its membership
    // proof passed. Coverage and normal admission are separate outcomes.
    BOOST_CHECK_EQUAL(manager.GetStats().admitted, 0U);
    BOOST_CHECK(manager.GetStats().unresolved > 0);
    manager.RemovePeer(owner.GetId());
    manager.RemovePeer(other.GetId());
    BOOST_CHECK_EQUAL(manager.GetStats().charged_bytes, 0U);
}
BOOST_AUTO_TEST_CASE(full_reconciliation_unknown_context_does_not_capture_pool) {
    using namespace lotus::v2::net::fullrecon;
    LOCK(NetEventsInterface::g_msgproc_mutex);
    RelayHarness h{m_node, PeerManager::Options{}};
    auto &node{h.AddPeer()};
    h.SendAll();
    Manager manager{*m_node.chainman, *m_node.mempool, *h.connman, *h.peerman};
    manager.SetPeer(node.GetId(), true);
    Request request;
    request.header.context = uint256::ONE;
    request.request = 1;
    request.work = Work::PAGE;
    DataStream stream;
    stream << request;
    BOOST_CHECK(manager.Handle(node, NetMsgType::GETMERKLIXBUCK, stream, 20s));
    const auto sent{h.Drain(node)};
    BOOST_REQUIRE_EQUAL(sent.full_replies.size(), 1U);
    BOOST_CHECK(sent.full_replies.front().status == Status::GONE);
    BOOST_CHECK_EQUAL(manager.GetStats().captures, 0U);
    BOOST_CHECK_EQUAL(manager.GetStats().verified_bodies, 0U);
}
BOOST_AUTO_TEST_CASE(full_reconciliation_renegotiation_retains_queued_exposure) {
    using namespace lotus::v2::net::fullrecon;
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{20'000'000ms};
    RelayHarness h{m_node, PeerManager::Options{}};
    auto &node{h.AddPeer()}; h.SendAll();
    Manager manager{*m_node.chainman, *m_node.mempool, *h.connman, *h.peerman};
    manager.SetPeer(node.GetId(), true);
    Request request; request.header.context = uint256::ONE; request.request = 1;
    DataStream stream; stream << request;
    manager.Handle(node, NetMsgType::GETMERKLIXBUCK, stream, 80s);
    const auto queued{manager.GetStats().charged_bytes};
    BOOST_REQUIRE_GT(queued, 0U);
    manager.SetPeer(node.GetId(), false);
    BOOST_CHECK_EQUAL(manager.GetStats().charged_bytes, queued);
    manager.SetPeer(node.GetId(), true);
    BOOST_CHECK_EQUAL(manager.GetStats().charged_bytes, queued);
    manager.SetPeer(node.GetId(), false);
    const auto replies{h.Drain(node)};
    BOOST_REQUIRE_EQUAL(replies.full_replies.size(), 1U);
    // Harness Drain intentionally clears real transport ownership below too.
    { LOCK(node.cs_vSend); node.nSendSize = 0; }
    manager.Tick(node, 20'000'250ms);
    BOOST_CHECK_LT(manager.GetStats().charged_bytes, queued);
    manager.RemovePeer(node.GetId());
    BOOST_CHECK_EQUAL(manager.GetStats().charged_bytes, 0U);
}
BOOST_AUTO_TEST_CASE(full_reconciliation_equal_digest_false_count_rejected) {
    using namespace lotus::v2::net::fullrecon;
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{19'000'000ms};
    RelayHarness h{m_node, PeerManager::Options{}};
    auto &node{h.AddPeer()}; h.SendAll();
    FastRandomContext rng{uint256{0x9e}};
    const auto body{MakeTx(rng)};
    AddToMempool(m_node, body);
    Snapshot snapshot{{body}, 1024 * 1024};
    Manager manager{*m_node.chainman, *m_node.mempool, *h.connman, *h.peerman};
    manager.SetPeer(node.GetId(), true);
    Offer offer; offer.header.context = rng.rand256();
    { LOCK(cs_main); offer.anchor = m_node.chainman->ActiveTip()->GetBlockHash(); }
    offer.children = snapshot.Children(Prefix{});
    for (auto &child : offer.children) if (child.count) child.count = 2;
    // Children/root remain self-consistent but the leaf digest proves the
    // pinned local singleton, so a false count may not silently skip its work.
    offer.root = Fold(offer.children, 0);
    // A well-formed hint for the claimed count; the hint is never authority.
    offer.sketch.assign(offer.root.count, snapshot.Sketch().front());
    DataStream stream; stream << offer;
    manager.Handle(node, NetMsgType::MERKLIXSYNC, stream, 70s);
    BOOST_CHECK_EQUAL(manager.GetStats().malformed, 1U);
    BOOST_CHECK_EQUAL(manager.GetStats().coverage_complete, 0U);
    BOOST_CHECK_EQUAL(manager.GetStats().verified_bodies, 0U);
}
BOOST_AUTO_TEST_CASE(full_reconciliation_timeout_retries_owned_work_and_releases) {
    using namespace lotus::v2::net::fullrecon;
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockTick clock{18'000'000ms};
    RelayHarness h{m_node, PeerManager::Options{}};
    auto &node{h.AddPeer()};
    h.SendAll();
    Manager manager{*m_node.chainman, *m_node.mempool, *h.connman, *h.peerman};
    manager.SetPeer(node.GetId(), true);
    FastRandomContext rng{uint256{0x9c}};
    Snapshot remote{{MakeTx(rng)}, 1024 * 1024};
    Offer offer;
    offer.header.context = rng.rand256();
    { LOCK(cs_main); offer.anchor = m_node.chainman->ActiveTip()->GetBlockHash(); }
    offer.root = remote.Root(); offer.children = remote.Children(Prefix{});
    offer.sketch = remote.Sketch();
    DataStream stream; stream << offer;
    manager.Handle(node, NetMsgType::MERKLIXSYNC, stream, 60s);
    uint64_t previous_request{0};
    for (int attempt = 0; attempt < 4; ++attempt) {
        const auto now{18'000'000ms + attempt * 5s};
        clock.Set(now);
        manager.Tick(node, now);
        const auto outgoing{h.Drain(node)};
        BOOST_REQUIRE_EQUAL(outgoing.full_requests.size(), 1U);
        const auto &request{outgoing.full_requests.front()};
        BOOST_CHECK(request.header.context == offer.header.context);
        BOOST_CHECK(request.request > previous_request);
        previous_request = request.request;
        // No response is provided: only the real monotonic deadline retries.
        BOOST_CHECK_EQUAL(manager.GetStats().coverage_complete, 0U);
    }
    clock.Set(18'020'000ms);
    manager.Tick(node, 18'020'000ms);
    const auto retired{h.Drain(node)};
    BOOST_CHECK(retired.full_requests.empty());
    BOOST_CHECK(std::any_of(retired.full_offers.begin(), retired.full_offers.end(),
        [&](const Offer &out) { return out.control == Control::CANCEL && out.header.context == offer.header.context; }));
    BOOST_CHECK_EQUAL(manager.GetStats().coverage_complete, 0U);
    BOOST_CHECK_EQUAL(manager.GetStats().unresolved, 1U);
    manager.RemovePeer(node.GetId());
    BOOST_CHECK_EQUAL(manager.GetStats().charged_bytes, 0U);
}
BOOST_AUTO_TEST_CASE(full_reconciliation_capture_reuse_old_membership_and_lease) {
    using namespace lotus::v2::net::fullrecon;
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto &chainman{static_cast<TestChainstateManager &>(*m_node.chainman)};
    chainman.JumpOutOfIbd();
    struct Reset { TestChainstateManager &chainman; ~Reset() { chainman.ResetIbd(); } } reset{chainman};
    MockTick clock{17'000'000ms};
    RelayHarness h{m_node, PeerManager::Options{}};
    auto &first{h.AddPeer()}, &second{h.AddPeer()}, &third{h.AddPeer()}, &fourth{h.AddPeer()};
    h.SendAll();
    Manager manager{chainman, *m_node.mempool, *h.connman, *h.peerman};
    for (auto *node : {&first, &second, &third, &fourth}) manager.SetPeer(node->GetId(), true);
    manager.Tick(first, 17'000'000ms);
    auto initial{h.Drain(first)};
    BOOST_REQUIRE_EQUAL(initial.full_offers.size(), 1U);
    BOOST_CHECK_EQUAL(manager.GetStats().captures, 1U);
    auto done = [&](CNode &node, const Header &header, std::chrono::microseconds time) {
        Offer ack; ack.header = header; ack.control = Control::DONE;
        DataStream stream; stream << ack;
        manager.Handle(node, NetMsgType::MERKLIXSYNC, stream, time);
    };
    done(first, initial.full_offers[0].header, 30s);
    FastRandomContext rng{uint256{0x9b}};
    std::vector<CTransactionRef> txs;
    for (int i = 0; i < 10; ++i) {
        txs.push_back(MakeTx(rng));
        AddToMempool(m_node, txs.back());
    }
    // A changed generation/new connection cannot force another full scan before
    // the node-wide capture interval. The offered cached generation is explicit.
    clock.Set(17'001'000ms);
    manager.Tick(second, 17'001'000ms);
    auto cached{h.Drain(second)};
    BOOST_REQUIRE_EQUAL(cached.full_offers.size(), 1U);
    BOOST_CHECK_EQUAL(cached.full_offers[0].root.count, 0U);
    BOOST_CHECK_EQUAL(manager.GetStats().captures, 1U);
    done(second, cached.full_offers[0].header, 31s);
    clock.Set(17'031'000ms);
    manager.Tick(third, 17'031'000ms);
    auto captured{h.Drain(third)};
    BOOST_REQUIRE_EQUAL(captured.full_offers.size(), 1U);
    BOOST_CHECK_EQUAL(captured.full_offers[0].root.count, 10U);
    BOOST_CHECK_EQUAL(manager.GetStats().captures, 2U);
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->removeRecursive(*txs[0], MemPoolRemovalReason::EXPIRY);
    }
    // An ordinary compatible tip extension cannot expire transport ownership.
    // This unit changes only the active index view; normal validation remains
    // outside this serving-only check and the fixture tip is restored by RAII.
    CBlockIndex extension;
    const BlockHash extension_hash{uint256{0x9d}};
    CBlockIndex *original_tip;
    { LOCK(cs_main); original_tip = chainman.ActiveTip(); }
    extension.pprev = original_tip;
    extension.nHeight = original_tip->nHeight + 1;
    extension.phashBlock = &extension_hash;
    struct RestoreTip {
        ChainstateManager &chainman; CBlockIndex &tip;
        ~RestoreTip() { LOCK(cs_main); chainman.ActiveChain().SetTip(tip); }
    } restore_tip{chainman, *original_tip};
    { LOCK(cs_main); chainman.ActiveChain().SetTip(extension); }
    clock.Set(17'032'000ms);
    manager.Tick(third, 17'032'000ms);
    BOOST_CHECK(h.Drain(third).full_offers.empty());
    Request request;
    request.header = captured.full_offers[0].header;
    request.request = 1;
    request.work = Work::PAGE;
    DataStream stream; stream << request;
    manager.Handle(third, NetMsgType::GETMERKLIXBUCK, stream, 40s);
    const auto pinned{h.Drain(third)};
    BOOST_REQUIRE_EQUAL(pinned.full_replies.size(), 1U);
    BOOST_CHECK(pinned.full_replies[0].status == Status::OK);
    BOOST_CHECK_EQUAL(pinned.full_replies[0].bodies.size(), 10U);
    BOOST_CHECK(Snapshot::PageDigest(Prefix{}, pinned.full_replies[0].bodies) ==
                captured.full_offers[0].root.digest);
    clock.Set(17'062'000ms);
    manager.Tick(fourth, 17'062'000ms);
    const auto changed{h.Drain(fourth)};
    BOOST_REQUIRE_EQUAL(changed.full_offers.size(), 1U);
    BOOST_CHECK_EQUAL(changed.full_offers[0].root.count, 9U);
    BOOST_CHECK(changed.full_offers[0].root.digest != captured.full_offers[0].root.digest);
    BOOST_CHECK_EQUAL(manager.GetStats().captures, 3U);
    clock.Set(17'093'000ms);
    manager.Tick(third, 17'093'000ms);
    h.Drain(third);
    ++request.request;
    DataStream expired; expired << request;
    manager.Handle(third, NetMsgType::GETMERKLIXBUCK, expired, 50s);
    const auto gone{h.Drain(third)};
    BOOST_REQUIRE_EQUAL(gone.full_replies.size(), 1U);
    BOOST_CHECK(gone.full_replies[0].status == Status::GONE);
    BOOST_CHECK_EQUAL(manager.GetStats().captures, 3U);
}
BOOST_AUTO_TEST_SUITE_END()
