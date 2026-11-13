// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_V2_FAST_SYNC_SERVE_H
#define BITCOIN_NODE_V2_FAST_SYNC_SERVE_H

#include <lotus_v2/fast_sync.h>

#include <string>

class ChainstateManager;

/**
 * Answers to a fast-sync peer's GETUTXOROOTS and GETUTXOSHARD for an
 * active-chain block, read from that block's state tree. Neither copies the
 * coin set or rebuilds a tree, so an answer costs the same however many
 * coins the state holds (a shard costs the coins it returns). The state must
 * be in the node's cache or stored as one complete file (a checkpoint or an
 * imported pivot); false otherwise, without reading any change file. A
 * state read for a peer does not enter the node's cache; the most recent one
 * is kept separately for further requests.
 */
bool ServeV2UtxoRoots(ChainstateManager &chainman,
                      const lotus::v2::GetUtxoRootsRequest &request,
                      lotus::v2::UtxoRootsMessage &out, std::string &error);

bool ServeV2UtxoShard(ChainstateManager &chainman,
                      const lotus::v2::GetUtxoShardRequest &request,
                      lotus::v2::UtxoShardMessage &out, std::string &error);

#endif // BITCOIN_NODE_V2_FAST_SYNC_SERVE_H
