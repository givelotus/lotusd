// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/metrics_collectors.h>

#include <addrman.h>
#include <avalanche/peermanager.h>
#include <avalanche/processor.h>
#include <banman.h>
#include <feerate.h>
#include <net/netsize_gossip.h>
#include <net/v2_protocol_handler.h>
#include <net_processing.h>
#include <node/context.h>
#include <node/metrics.h>
#include <sync.h>
#include <txconflicting.h>
#include <txmempool.h>
#include <txorphanage.h>

#include <cmath>
#include <cstdint>
#include <vector>

namespace node {

namespace {
    GlobalMutex g_collectors_mutex;
    std::vector<uint64_t> g_collectors GUARDED_BY(g_collectors_mutex);

    void AddAvalancheCollector(NodeMetrics &m, avalanche::Processor &ava) {
        g_collectors.push_back(m.registry.AddCollector([&m, &ava] {
            const auto quorum{ava.getQuorumFigures()};
            m.avalanche_quorum_established.Set(ava.isQuorumLatched() ? 1 : 0);
            m.avalanche_quorum_nodes.Set(double(quorum.nodeCount));
            m.avalanche_quorum_score.Set(double(quorum.totalScore), 0);
            m.avalanche_quorum_score.Set(double(quorum.connectedScore), 1);
            // cs_peerManager, briefly: four size reads
            ava.withPeerManager([&](const avalanche::PeerManager &pm) {
                using P = AvalancheProofPool;
                m.avalanche_proofs.Set(
                    double(pm.getValidProofPool().countProofs()),
                    size_t(P::VALID));
                m.avalanche_proofs.Set(
                    double(pm.getConflictingProofPool().countProofs()),
                    size_t(P::CONFLICTING));
                m.avalanche_proofs.Set(
                    double(pm.getImmatureProofPool().countProofs()),
                    size_t(P::IMMATURE));
                m.avalanche_proofs.Set(
                    double(pm.getDanglingProofPool().countProofs()),
                    size_t(P::DANGLING));
            });
        }));
    }
    void AddMempoolCollector(NodeMetrics &m, CTxMemPool &mempool) {
        g_collectors.push_back(m.registry.AddCollector([&m, &mempool] {
            // mempool.cs, briefly, as getmempoolinfo and estimatefee take it
            const auto per_byte{[](const CFeeRate &rate) {
                return double(rate.GetFeePerK() / SATOSHI) / 1000;
            }};
            m.mempool_min_fee_rate.Set(per_byte(mempool.GetMinFee()), 0);
            m.mempool_min_fee_rate.Set(per_byte(mempool.estimateFee()), 1);
            // The pools' own mutexes, briefly
            m.tx_pool_transactions.Set(
                double(mempool.withOrphanage(
                    [](const TxOrphanage &pool) { return pool.Size(); })),
                0);
            m.tx_pool_transactions.Set(
                double(mempool.withConflicting(
                    [](const TxConflicting &pool) { return pool.Size(); })),
                1);
        }));
    }
    void AddSnapshotSyncCollector(NodeMetrics &m,
                                  lotus::v2::net::V2PeerProtocolHandler &v2) {
        g_collectors.push_back(m.registry.AddCollector([&m, &v2] {
            // The handler's mutex, briefly, as getfastsyncinfo takes it
            const auto status{v2.GetFastSyncSwarmStatus()};
            for (size_t i = 0; i < metric_labels::SnapshotSyncStates().size();
                 ++i) {
                m.snapshot_sync_state.Set(size_t(status.state) == i ? 1 : 0, i);
            }
            m.snapshot_sync_pivot_height.Set(double(status.pivot_height));
            m.snapshot_sync_shards.Set(double(status.total_non_empty_shards),
                                       0);
            m.snapshot_sync_shards.Set(double(status.verified_shards), 1);
            m.snapshot_sync_shards.Set(double(status.pending_shards), 2);
            m.snapshot_sync_shards.Set(double(status.in_flight_shards), 3);
            m.snapshot_sync_coins_imported.Set(double(status.coins_imported));
            m.snapshot_sync_blocks_peeled.Set(double(status.blocks_peeled));
            m.snapshot_sync_peers.Set(double(status.active_peers), 0);
            m.snapshot_sync_peers.Set(double(status.banned_swarm_peers), 1);
        }));
    }

    void AddPeersCollector(NodeMetrics &m, const AddrMan *addrman,
                           BanMan *banman) {
        g_collectors.push_back(m.registry.AddCollector([&m, addrman, banman] {
            if (addrman) {
                // addrman's own mutex, briefly
                const auto [new_count, tried_count]{addrman->NewTriedCounts()};
                m.addrman_addresses.Set(double(new_count), 0);
                m.addrman_addresses.Set(double(tried_count), 1);
            }
            if (banman) {
                // The ban list's mutex, for a copy (as listbanned)
                banmap_t banned;
                banman->GetBanned(banned);
                m.p2p_banned.Set(double(banned.size()));
            }
        }));
    }
} // namespace

namespace {
    void AddNetworkSizeCollector(NodeMetrics &m, netsize::Gossip &gossip) {
        g_collectors.push_back(m.registry.AddCollector([&m, &gossip] {
            const auto est{gossip.GetEstimate()};
            m.estimated_network_size.Set(est.size ? *est.size : NAN);
            m.estimated_network_size_blocks.Set(double(est.blocks));
            const auto get{[](const std::atomic<uint64_t> &v) {
                return v.load(std::memory_order_relaxed);
            }};
            m.netsize_claims_sent.Set(get(gossip.m_sent));
            m.netsize_claims_received.Set(get(gossip.m_unverified), 0);
            m.netsize_claims_received.Set(get(gossip.m_held_claims), 1);
            m.netsize_claims_received.Set(get(gossip.m_verified), 2);
            m.netsize_claims_received.Set(get(gossip.m_bad_proof), 3);
            m.netsize_minimum_changes.Set(get(gossip.m_minimum_changes));
            m.netsize_verify_seconds.Set(get(gossip.m_verify_ns));
            m.netsize_peers.Set(double(get(gossip.m_peers_inbound)), 0);
            m.netsize_peers.Set(double(get(gossip.m_peers_outbound)), 1);
        }));
    }
} // namespace

void StartNodeMetricsCollectors(NodeContext &node) {
    NodeMetrics *m{GetNodeMetrics()};
    if (!m) {
        return;
    }
    LOCK(g_collectors_mutex);
    if (node.avalanche) {
        AddAvalancheCollector(*m, *node.avalanche);
    }
    if (node.mempool) {
        AddMempoolCollector(*m, *node.mempool);
    }
    if (node.peerman) {
        if (auto *v2{node.peerman->GetV2ProtocolHandler()}) {
            AddSnapshotSyncCollector(*m, *v2);
        }
    }
    AddPeersCollector(*m, node.addrman.get(), node.banman.get());
    if (node.netsize) {
        AddNetworkSizeCollector(*m, *node.netsize);
    }
}

void StopNodeMetricsCollectors() {
    NodeMetrics *m{GetNodeMetrics()};
    LOCK(g_collectors_mutex);
    if (m) {
        for (const uint64_t id : g_collectors) {
            m->registry.RemoveCollector(id);
        }
    }
    g_collectors.clear();
}

} // namespace node
