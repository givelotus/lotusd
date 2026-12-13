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
#include <node/snowstorm.h>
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

    void AddSnowstormCollector(NodeMetrics &m) {
        g_collectors.push_back(m.registry.AddCollector([&m] {
            // The host's leaf mutex, for a copy of what its owner last
            // published; nothing while no host runs (-snowstorm=0)
            auto *host{GetSnowstorm()};
            if (!host) {
                return;
            }
            const SnowstormMetricValues v{host->MetricValues()};
            m.snowstorm_pollable_peers.Set(double(v.pollable_peers));
            m.snowstorm_polled_peers.Set(double(v.polled_per_round));
            m.snowstorm_tips.Set(v.tips_on, 0);
            m.snowstorm_tips.Set(v.tips - v.tips_on - v.tips_refused, 1);
            m.snowstorm_tips.Set(v.tips_refused, 2);
            m.snowstorm_network_size_at_tip.Set(v.network_size_at_tip);
            m.snowstorm_rounds_may_open.Set(v.rounds_may_open ? 1 : 0);
            m.snowstorm_frozen_batches.Set(v.frozen_batches);
            m.snowstorm_frozen_transactions.Set(v.frozen_bodies);
            const size_t buckets{metric_labels::SnowstormPolled().size()};
            const size_t results{v.rounds.size()};
            std::vector<uint64_t> rounds(buckets * results, 0);
            for (size_t r{0}; r < results; ++r) {
                for (size_t n{1}; n < v.rounds[r].size(); ++n) {
                    rounds[SnowstormPolledSeries(n) * results + r] +=
                        v.rounds[r][n];
                }
            }
            for (size_t i{0}; i < rounds.size(); ++i) {
                m.snowstorm_rounds.Set(rounds[i], i);
            }
            m.snowstorm_run_resets.Set(v.run_resets);
            m.snowstorm_contested_bounds.Set(v.contested_bounds);
            m.snowstorm_prefix_isolated_rounds.Set(v.prefix_isolated_rounds);
            m.snowstorm_repairs.Set(v.repairs_started, 0);
            m.snowstorm_repairs.Set(v.repairs_completed, 1);
            m.snowstorm_repairs.Set(v.repairs_aborted, 2);
            m.snowstorm_repairs.Set(v.repairs_short_of_reporters, 3);
            const size_t kinds{v.frames_sent.size()};
            for (size_t k{0}; k < kinds; ++k) {
                m.snowstorm_frames.Set(v.frames_sent[k], k);
                m.snowstorm_frames.Set(v.frames_received[k], kinds + k);
                m.snowstorm_bytes.Set(v.bytes_sent[k], k);
                m.snowstorm_bytes.Set(v.bytes_received[k], kinds + k);
            }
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
    AddSnowstormCollector(*m);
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
