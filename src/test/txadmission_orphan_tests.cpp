// Copyright (c) 2026 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <config.h>
#include <consensus/amount.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/standard.h>
#include <sync.h>
#include <txmempool.h>
#include <txorphanage.h>
#include <validation.h>

#include <test/util/net.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace {
using namespace std::chrono_literals;

/**
 * A PeerManager with parallel admission and two connected peers (A and B),
 * whose admission thread holds one transaction's verdict until released.
 */
class HeldVerdictPeers {
public:
    HeldVerdictPeers(node::NodeContext &node, const CTransactionRef &held_tx)
        : m_node{node}, m_held_txid{held_tx->GetId()},
          m_config{node.chainman->GetConfig()} {
        PeerManager::Options peer_opts;
        peer_opts.deterministic_rng = true;
        peer_opts.parallel_admission = true;
        peer_opts.parallel_admission_threads = 2;
        peer_opts.tx_admission_verdict_hook =
            [this](const std::vector<CTransactionRef> &batch) {
                for (const auto &tx : batch) {
                    if (tx->GetId() != m_held_txid) continue;
                    std::unique_lock lock{m_hook_mutex};
                    m_held = true;
                    m_hook_cv.notify_all();
                    m_hook_cv.wait(lock, [this] { return m_released; });
                }
            };
        m_connman = std::make_unique<ConnmanTestMsg>(m_config, 0x1337, 0x1337,
                                                     *node.addrman);
        m_peerman = PeerManager::make(*m_connman, *node.addrman, nullptr,
                                      *node.chainman, *node.mempool, nullptr,
                                      peer_opts);
        CConnman::Options opts;
        opts.m_msgproc = {m_peerman.get()};
        opts.nSendBufferMaxSize = 16 * 1024 * 1024;
        m_connman->Init(opts);
        LOCK(NetEventsInterface::g_msgproc_mutex);
        for (NodeId id : {NodeId{1}, NodeId{2}}) {
            auto *peer = new CNode(id, nullptr, CAddress(), 0, 0, 0, CAddress(),
                                   "", ConnectionType::OUTBOUND_FULL_RELAY,
                                   false);
            m_connman->Handshake(*peer, true, NODE_NETWORK, NODE_NETWORK,
                                 PROTOCOL_VERSION, true);
            m_connman->AddTestNode(*peer);
            m_peers.push_back(peer);
        }
    }

    ~HeldVerdictPeers() {
        // Never leave the admission thread blocked, also when a check threw.
        Release();
        {
            LOCK(NetEventsInterface::g_msgproc_mutex);
            for (CNode *peer : m_peers) {
                m_peerman->FinalizeNode(m_config, *peer);
            }
        }
        m_connman->ClearTestNodes();
        // Stops the admission thread before the connman goes.
        m_peerman.reset();
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->clear();
    }

    CNode &A() { return *m_peers[0]; }
    CNode &B() { return *m_peers[1]; }

    void SendTx(CNode &peer, const CTransactionRef &tx) {
        auto msg{NetMsg::Make(NetMsgType::TX, *tx)};
        BOOST_REQUIRE(m_connman->ReceiveMsgFrom(peer, msg));
    }

    void ProcessOnce(CNode &peer)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        m_connman->ProcessMessagesOnce(peer);
    }

    template <typename Done>
    void ProcessUntil(CNode &peer, Done &&done)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        const auto deadline{SteadyClock::now() + 10s};
        while (!done()) {
            BOOST_REQUIRE(SteadyClock::now() < deadline);
            m_connman->ProcessMessagesOnce(peer);
            std::this_thread::sleep_for(1ms);
        }
    }

    void WaitUntilHeld() {
        std::unique_lock lock{m_hook_mutex};
        BOOST_REQUIRE(m_hook_cv.wait_for(lock, 10s, [this] { return m_held; }));
    }

    void Release() {
        {
            std::lock_guard lock{m_hook_mutex};
            m_released = true;
        }
        m_hook_cv.notify_all();
    }

    bool InMempool(const CTransactionRef &tx) const {
        return m_node.mempool->exists(tx->GetId());
    }

    bool InOrphanage(const CTransactionRef &tx) const {
        return m_node.mempool->withOrphanage([&](TxOrphanage &orphanage) {
            return orphanage.HaveTx(tx->GetId());
        });
    }

    bool HasOrphanWork(CNode &peer) const {
        return m_node.mempool->withOrphanage([&](TxOrphanage &orphanage) {
            return orphanage.HaveTxToReconsider(peer.GetId());
        });
    }

    /** Release the held verdict and let both peers settle. */
    void ReleaseAndSettle(const CTransactionRef &tx)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        Release();
        ProcessUntil(B(), [&] { return InOrphanage(tx) || InMempool(tx); });
        for (int i = 0; i < 20; ++i) {
            ProcessOnce(A());
            ProcessOnce(B());
        }
    }

private:
    node::NodeContext &m_node;
    const TxId m_held_txid;
    const Config &m_config;
    std::mutex m_hook_mutex;
    std::condition_variable m_hook_cv;
    bool m_held{false};
    bool m_released{false};
    std::unique_ptr<ConnmanTestMsg> m_connman;
    std::unique_ptr<PeerManager> m_peerman;
    std::vector<CNode *> m_peers;
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(txadmission_orphan_tests, TestChain100Setup)

/**
 * The admission thread can compute a missing-inputs verdict for a child while
 * the message thread admits the child's parent from the orphanage. The child
 * then reaches the message thread after the parent has queued its children for
 * reconsideration; it must still be admitted.
 */
BOOST_AUTO_TEST_CASE(orphan_whose_parent_is_admitted_during_its_verdict) {
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    // grandparent <- parent <- child, all paying to the coinbase key.
    const CScript script{GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()))};
    const auto grandparent{MakeTransactionRef(CreateValidMempoolTransaction(
        m_coinbase_txns[0], 0, 0, coinbaseKey, script, 49 * COIN,
        /*submit=*/false))};
    const auto parent{MakeTransactionRef(CreateValidMempoolTransaction(
        grandparent, 0, 101, coinbaseKey, script, 48 * COIN,
        /*submit=*/false))};
    const auto child{MakeTransactionRef(CreateValidMempoolTransaction(
        parent, 0, 101, coinbaseKey, script, 47 * COIN, /*submit=*/false))};

    HeldVerdictPeers peers{m_node, child};
    LOCK(NetEventsInterface::g_msgproc_mutex);

    // 1. The parent is an orphan from peer A.
    peers.SendTx(peers.A(), parent);
    peers.ProcessUntil(peers.A(), [&] { return peers.InOrphanage(parent); });

    // 2. The grandparent's verdict is handled while processing peer B, so the
    //    parent waits in peer A's work set.
    peers.SendTx(peers.A(), grandparent);
    peers.ProcessOnce(peers.A());
    peers.ProcessUntil(peers.B(), [&] { return peers.HasOrphanWork(peers.A()); });
    BOOST_REQUIRE(peers.InMempool(grandparent));
    BOOST_REQUIRE(peers.InOrphanage(parent));

    // 3. Peer B sends the child; its verdict (missing inputs) is computed and
    //    held before the message thread sees it.
    peers.SendTx(peers.B(), child);
    peers.ProcessOnce(peers.B());
    peers.WaitUntilHeld();

    // 4. The message thread admits the parent from peer A's work set.
    peers.ProcessUntil(peers.A(), [&] { return peers.InMempool(parent); });
    BOOST_REQUIRE(!peers.InOrphanage(child));

    // 5. The child's verdict arrives after its parent was admitted.
    peers.ReleaseAndSettle(child);
    BOOST_CHECK(peers.InMempool(child));
    BOOST_CHECK(!peers.InOrphanage(child));
}

/**
 * As above, but a block confirms the parent between the child's verdict and
 * its handling.
 */
BOOST_AUTO_TEST_CASE(orphan_whose_parent_is_mined_during_its_verdict) {
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    const CScript script{GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()))};
    const CMutableTransaction parent_mtx{CreateValidMempoolTransaction(
        m_coinbase_txns[0], 0, 0, coinbaseKey, script, 49 * COIN,
        /*submit=*/false)};
    const auto parent{MakeTransactionRef(parent_mtx)};
    const auto child{MakeTransactionRef(CreateValidMempoolTransaction(
        parent, 0, 101, coinbaseKey, script, 48 * COIN, /*submit=*/false))};

    HeldVerdictPeers peers{m_node, child};
    LOCK(NetEventsInterface::g_msgproc_mutex);

    // 1. Peer B sends the child; its verdict (missing inputs) is held.
    peers.SendTx(peers.B(), child);
    peers.ProcessOnce(peers.B());
    peers.WaitUntilHeld();

    // 2. A block confirms the parent.
    CreateAndProcessBlock({parent_mtx}, script);
    BOOST_REQUIRE(WITH_LOCK(cs_main, return m_node.chainman->ActiveChainstate()
                                         .CoinsTip()
                                         .HaveCoin(COutPoint(parent->GetId(), 0))));

    // 3. The child's verdict arrives after its parent was mined.
    peers.ReleaseAndSettle(child);
    BOOST_CHECK(peers.InMempool(child));
    BOOST_CHECK(!peers.InOrphanage(child));
}

BOOST_AUTO_TEST_SUITE_END()
