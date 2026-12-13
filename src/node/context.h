// Copyright (c) 2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_CONTEXT_H
#define BITCOIN_NODE_CONTEXT_H

#include <kernel/context.h>

#include <atomic>
#include <cassert>
#include <cstdlib>
#include <functional>
#include <memory>
#include <thread>
#include <vector>

class ArgsManager;
class AddrMan;
class BanMan;
class BaseIndex;
class CConnman;
class ValidationSignals;
class CScheduler;
class CTxMemPool;
class ChainstateManager;
class PeerManager;
namespace interfaces {
class Chain;
class ChainClient;
class WalletClient;
} // namespace interfaces
namespace avalanche {
class Processor;
} // namespace avalanche
namespace netsize {
class Gossip;
} // namespace netsize

namespace lotus::v2 {
} // namespace lotus::v2

namespace lotus::v2::node {
class MiningPoolManager;
} // namespace lotus::v2::node

namespace node {
class SnowstormInterface;
class SnapshotPublisher;
class TemplateBuilder;
class RpcAdmissionDispatcher;
class KernelNotifications;
using lotus::v2::node::MiningPoolManager;

//! NodeContext struct containing references to chain state and connection
//! state.
//!
//! This is used by init, rpc, and test code to pass object references around
//! without needing to declare the same variables and parameters repeatedly, or
//! to use globals. More variables could be added to this struct (particularly
//! references to validation objects) to eliminate use of globals
//! and make code more modular and testable. The struct isn't intended to have
//! any member functions. It should just be a collection of references that can
//! be used without pulling in unwanted dependencies or functionality.
struct NodeContext {
    std::shared_ptr<SnapshotPublisher> snapshot_publisher;
    //! libbitcoin_kernel context
    std::unique_ptr<kernel::Context> kernel;
    std::unique_ptr<AddrMan> addrman;
    std::unique_ptr<CConnman> connman;
    std::unique_ptr<RpcAdmissionDispatcher> rpc_admission;
    std::unique_ptr<CTxMemPool> mempool;
    std::unique_ptr<PeerManager> peerman;
    std::unique_ptr<ChainstateManager> chainman;
    std::unique_ptr<BanMan> banman;
    // Currently a raw pointer because the memory is not managed by this struct
    ArgsManager *args{nullptr};
    // raw pointers because memory is not managed by this struct
    std::vector<BaseIndex *> indexes;
    std::unique_ptr<interfaces::Chain> chain;
    //! List of all chain clients (wallet processes or other client) connected
    //! to node.
    std::vector<std::unique_ptr<interfaces::ChainClient>> chain_clients;
    //! Reference to chain client that should used to load or create wallets
    //! opened by the gui.
    interfaces::WalletClient *wallet_client{nullptr};
    std::unique_ptr<CScheduler> scheduler;
    std::function<void()> rpc_interruption_point = [] {};
    //! Issues blocking calls about sync status, errors and warnings
    std::unique_ptr<KernelNotifications> notifications;
    //! Issues calls about blocks and transactions
    std::unique_ptr<ValidationSignals> validation_signals;
    std::atomic<int> exit_status{EXIT_SUCCESS};
    std::thread background_init_thread;
    std::atomic<bool> stop_deferred_snapsync{false};
    std::thread deferred_snapsync_thread;

    std::unique_ptr<avalanche::Processor> avalanche;
    std::unique_ptr<SnowstormInterface> snowstorm;
    //! The block templates every miner of this node reads (node/miner.h)
    std::unique_ptr<TemplateBuilder> template_builder;
    //! The estimated network size (net/netsize_gossip.h)
    std::unique_ptr<netsize::Gossip> netsize;
    // Atomic publication; each handler retains a strong reference until return.
    std::shared_ptr<MiningPoolManager> mining_pool;

    //! Declare default constructor and destructor that are not inline, so code
    //! instantiating the NodeContext struct doesn't need to #include class
    //! definitions for all the unique_ptr members.
    NodeContext();
    ~NodeContext();
};
} // namespace node

#endif // BITCOIN_NODE_CONTEXT_H
