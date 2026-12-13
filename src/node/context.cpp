// Copyright (c) 2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/snowstorm.h>
#include <node/context.h>

#include <addrman.h>
#include <avalanche/processor.h>
#include <banman.h>
#include <interfaces/chain.h>
#include <kernel/context.h>
#include <net.h>
#include <net/netsize_gossip.h>
#include <net_processing.h>
#include <node/kernel_notifications.h>
#include <node/miner.h>
#include <node/mining_pool.h>
#include <node/snapshot.h>
#include <node/transaction.h>
#include <scheduler.h>
#include <txmempool.h>
#include <validation.h>

namespace node {
NodeContext::NodeContext()
    : snapshot_publisher(GetGlobalSnapshotPublisherPtr()) {}
NodeContext::~NodeContext() {
    rpc_admission.reset();
    StopMiningPool(*this);
}
} // namespace node
