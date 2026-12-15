// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The fast-sync replies a node serves (utxoroots, utxoshard, blockundo) are
// read from the block's UTXO tree, walking down to what each carries. Until
// now the node copied every coin of the state for each reply and exported
// from that copy. These tests hold the two to the same bytes: the exporters
// on many coin sets, in memory and read from a store, and the handlers on a
// chain, against the copy they used to make.

#include <net/v2_protocol_handler.h>

#include <chain.h>
#include <chainparams.h>
#include <config.h>
#include <consensus/merkle.h>
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/fast_sync_serve.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/utxo_tree_cache.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <primitives/block_state_store.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <streams.h>
#include <util/time.h>
#include <validation.h>

#include <test/util/mining.h>
#include <test/util/net.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <future>
#include <map>
#include <optional>
#include <set>
#include <thread>
#include <vector>

namespace {

using namespace lotus::v2;
using lotus::v2::Coin;
using lotus::v2::Hash;

const ChainId TEST_CHAIN{{0x5E}};

Coin MakeCoin(FastRandomContext &rng, const Hash &txid, uint32_t index) {
    Coin coin;
    coin.outpoint.tx_id = txid;
    coin.outpoint.index = index;
    coin.output.value = 1 + rng.randrange(1'000'000);
    coin.output.branches = {
        BranchLeaf(std::vector<uint8_t>(1 + rng.randrange(40), 0x4e))};
    coin.output.paths = {{0}};
    coin.creation_height = 1 + rng.randrange(500);
    coin.creation_parent_mtp = 1'000'000 + coin.creation_height * 120;
    coin.coinbase = rng.randbool();
    coin.fee_per_output = rng.randrange(1000);
    // Some coins leave their expiration to be computed when they are
    // stored, as a coin made before it was set does.
    coin.expiration_height =
        rng.randrange(8) == 0 ? 0 : 100'000 + rng.randrange(1000);
    return coin;
}

Hash RandomHash(FastRandomContext &rng) {
    Hash hash;
    const uint256 r = rng.rand256();
    std::memcpy(hash.data(), r.begin(), 32);
    return hash;
}

// Random transactions, and transactions whose ids share their first two
// bytes (`clustered` of them, many outputs each): their coins share the
// first 16 bits of their keys, so shards of every depth up to 16 hold
// several coins, and some subtrees split only below depth 16.
std::vector<Coin> MakeCoins(FastRandomContext &rng, size_t random_txs,
                            size_t clustered) {
    std::vector<Coin> coins;
    for (size_t i = 0; i < random_txs; ++i) {
        const Hash txid = RandomHash(rng);
        const uint32_t outputs = 1 + rng.randrange(3);
        for (uint32_t j = 0; j < outputs; ++j) {
            coins.push_back(MakeCoin(rng, txid, j));
        }
    }
    for (size_t i = 0; i < clustered; ++i) {
        Hash txid = RandomHash(rng);
        txid[0] = 0x3C;
        txid[1] = static_cast<uint8_t>(rng.randrange(4));
        const uint32_t outputs = 1 + rng.randrange(12);
        for (uint32_t j = 0; j < outputs; ++j) {
            coins.push_back(MakeCoin(rng, txid, j));
        }
    }
    return coins;
}

SmtNodePtr TreeOf(const std::vector<Coin> &coins, bool batch) {
    SmtNodePtr root;
    if (batch) {
        SmtBatchUpdateParallel(root, std::span<const Outpoint>{}, coins);
    } else {
        for (const Coin &coin : coins) {
            BOOST_REQUIRE(SmtInsert(root, coin));
        }
    }
    return root;
}

void CollectCoins(const SmtNodePtr &node, std::vector<Coin> &out) {
    if (!node) {
        return;
    }
    SmtNodePtr hold;
    const SmtNode *loaded = SmtLoad(node, hold);
    if (loaded->IsLeaf()) {
        out.push_back(*loaded->coin);
        return;
    }
    CollectCoins(loaded->child[0], out);
    CollectCoins(loaded->child[1], out);
}

// The coin set the handlers built for each reply until now: the coins of
// the tree, sorted by outpoint (GetV2BlockStateCoinsAndMonetary), filled
// into a UtxoSet. False when a coin did not go in, as the handlers then
// sent nothing.
bool CopiedSet(const SmtNodePtr &root, UtxoSet &set) {
    std::vector<Coin> coins;
    CollectCoins(root, coins);
    std::sort(coins.begin(), coins.end(), [](const Coin &a, const Coin &b) {
        if (a.outpoint.tx_id != b.outpoint.tx_id) {
            return a.outpoint.tx_id < b.outpoint.tx_id;
        }
        return a.outpoint.index < b.outpoint.index;
    });
    for (const Coin &coin : coins) {
        if (!set.Insert(coin)) {
            return false;
        }
    }
    return true;
}

Header MakeHeader(const ChainId &chain, const SmtNodePtr &root,
                  const MonetaryState &monetary) {
    Header h{};
    h.version = 2;
    h.prev_id.fill(0x11);
    h.bits = 0x207fffff;
    h.time = 1'000'000;
    h.nonce = 7;
    h.size = HEADER_SIZE + 4;
    h.height = 600;
    h.tx_root.fill(0x22);
    h.state_root = StateRoot(chain, h.height, SmtRoot(root), monetary);
    return h;
}

std::optional<std::vector<uint8_t>> ShardBytes(bool ok,
                                               const UtxoShardMessage &msg) {
    if (!ok) {
        return std::nullopt;
    }
    std::vector<uint8_t> out;
    std::string error;
    BOOST_REQUIRE(EncodeUtxoShardMessage(msg, out, error));
    return out;
}

// Every request whose prefix a coin of the set has, at every depth, the
// sibling of each, and random ones; all 256 at depth 8.
std::vector<std::pair<uint8_t, uint16_t>>
ShardRequests(FastRandomContext &rng, const std::vector<Coin> &coins) {
    std::set<std::pair<uint8_t, uint16_t>> requests;
    for (uint16_t s = 0; s < 256; ++s) {
        requests.emplace(8, s);
    }
    const size_t sampled = std::min<size_t>(coins.size(), 300);
    for (size_t i = 0; i < sampled; ++i) {
        const Hash key = OutpointKey(coins[(i * 7919) % coins.size()].outpoint);
        for (uint8_t depth = 9; depth <= 16; ++depth) {
            const uint16_t bits = OutpointPrefixBits(key, depth);
            requests.emplace(depth, bits);
            requests.emplace(
                depth, static_cast<uint16_t>(bits ^ (1u << (depth - 1))));
        }
    }
    for (uint8_t depth = 9; depth <= 16; ++depth) {
        for (int i = 0; i < 20; ++i) {
            const uint32_t limit = uint32_t{1} << depth;
            requests.emplace(depth,
                             static_cast<uint16_t>(rng.randrange(limit)));
        }
    }
    return {requests.begin(), requests.end()};
}

// The replies from the tree are those from the copied set, byte for byte,
// including which requests get none.
void CheckSameReplies(FastRandomContext &rng, const std::vector<Coin> &coins,
                      const SmtNodePtr &root) {
    UtxoSet set;
    BOOST_REQUIRE(CopiedSet(root, set));
    BOOST_REQUIRE(SmtRoot(root) == set.Root());

    const MonetaryState monetary = GetInitialV2MonetaryState();
    for (const bool matching : {true, false}) {
        Header header = MakeHeader(TEST_CHAIN, root, monetary);
        if (!matching) {
            header.state_root[3] ^= 0x40;
        }
        UtxoRootsMessage copied, walked;
        std::string copied_error, walked_error;
        const bool copied_ok = ExportUtxoRoots(set, TEST_CHAIN, header,
                                               monetary, copied, copied_error);
        const bool walked_ok = ExportUtxoRootsFromTree(
            root, TEST_CHAIN, header, monetary, walked, walked_error);
        BOOST_CHECK_EQUAL(copied_ok, matching);
        BOOST_REQUIRE_EQUAL(copied_ok, walked_ok);
        BOOST_CHECK_EQUAL(copied_error, walked_error);
        if (copied_ok) {
            BOOST_CHECK(EncodeUtxoRootsMessage(copied) ==
                        EncodeUtxoRootsMessage(walked));
        }
    }

    Hash pivot = RandomHash(rng);
    size_t answered = 0;
    for (const auto &[depth, bits] : ShardRequests(rng, coins)) {
        // The wire limit, and a small one that refuses larger shards.
        for (const size_t max_leaves : {kMaxUtxoShardLeaves, size_t{3}}) {
            UtxoShardMessage copied, walked;
            std::string copied_error, walked_error;
            const bool copied_ok = ExportUtxoShard(
                set, pivot, depth, bits, copied, copied_error, max_leaves);
            const bool walked_ok = ExportUtxoShardFromTree(
                root, pivot, depth, bits, walked, walked_error, max_leaves);
            BOOST_REQUIRE_EQUAL(copied_ok, walked_ok);
            BOOST_CHECK_EQUAL(copied_error, walked_error);
            BOOST_CHECK(ShardBytes(copied_ok, copied) ==
                        ShardBytes(walked_ok, walked));
            answered += copied_ok;
        }
    }
    BOOST_CHECK_GT(answered, 0U);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(utxo_serving_tests, BasicTestingSetup)

using namespace lotus::v2;
using lotus::v2::Coin;
using lotus::v2::Hash;

BOOST_AUTO_TEST_CASE(replies_from_the_tree_match_replies_from_a_copy) {
    FastRandomContext rng(/*fDeterministic=*/true);
    // No coins, one, two, a few clustered, and sets large enough that every
    // depth-8 shard holds coins.
    const std::vector<std::pair<size_t, size_t>> sizes{
        {0, 0}, {1, 0}, {2, 0}, {0, 3}, {40, 10}, {3000, 60}, {12000, 200}};
    for (const auto &[random_txs, clustered] : sizes) {
        const std::vector<Coin> coins = MakeCoins(rng, random_txs, clustered);
        for (const bool batch : {false, true}) {
            if (batch && coins.size() < 32) {
                continue;
            }
            CheckSameReplies(rng, coins, TreeOf(coins, batch));
        }
    }
}

BOOST_AUTO_TEST_CASE(replies_from_a_stored_tree_match_replies_from_a_copy) {
    // A tree whose nodes are in a store, read through a cache too small to
    // hold them, as a node's tree is read when its coins outgrow memory.
    FastRandomContext rng(/*fDeterministic=*/true);
    const std::vector<Coin> coins = MakeCoins(rng, 6000, 120);
    const fs::path dir = m_args.GetDataDirBase() / "served_tree";
    BlockStateStore store(fs::PathToString(dir), TEST_CHAIN);
    StoredBlockState state;
    state.utxo_root = TreeOf(coins, /*batch=*/true);
    state.mon_state = GetInitialV2MonetaryState();
    state.height = 1;
    BlockHash block;
    block.SetNull();
    store.Flush(block, state, {}, 0);
    const SmtNodePtr root = store.Flushed()->second.utxo_root;
    BOOST_REQUIRE(root && !root->IsLoaded());
    SetSmtNodeCacheBytesForTest(64 * 1024);
    CheckSameReplies(rng, coins, root);
    // A shard reads its own coins and its path, not the whole tree.
    const auto misses = GetSmtNodeCacheStats().misses;
    UtxoShardMessage shard;
    std::string error;
    BOOST_REQUIRE(ExportUtxoShardFromTree(root, Hash{}, 8, 0x17, shard, error));
    BOOST_CHECK_LT(GetSmtNodeCacheStats().misses - misses,
                   4 * shard.coins.size() + 64);
    SetSmtNodeCacheBytesForTest(SMT_NODE_CACHE_BYTES);
}

BOOST_AUTO_TEST_CASE(a_shard_too_large_is_refused_before_its_coins_are_read) {
    // Read from a store through a cache too small to hold the tree, so
    // every node read is counted: refusing a shard reads its path alone.
    FastRandomContext rng(/*fDeterministic=*/true);
    const std::vector<Coin> coins = MakeCoins(rng, 4000, 0);
    const fs::path dir = m_args.GetDataDirBase() / "refused_shard";
    BlockStateStore store(fs::PathToString(dir), TEST_CHAIN);
    StoredBlockState state;
    state.utxo_root = TreeOf(coins, /*batch=*/true);
    state.mon_state = GetInitialV2MonetaryState();
    state.height = 1;
    BlockHash block;
    block.SetNull();
    store.Flush(block, state, {}, 0);
    const SmtNodePtr root = store.Flushed()->second.utxo_root;
    SetSmtNodeCacheBytesForTest(16 * 1024);
    const auto misses = GetSmtNodeCacheStats().misses;
    UtxoShardMessage shard;
    std::string error;
    BOOST_CHECK(!ExportUtxoShardFromTree(root, Hash{}, 8, 0, shard, error,
                                         /*max_shard_leaves=*/1));
    BOOST_CHECK(error.find("exceeds maximum leaf count") != std::string::npos);
    BOOST_CHECK_LE(GetSmtNodeCacheStats().misses - misses, 8U);
    SetSmtNodeCacheBytesForTest(SMT_NODE_CACHE_BYTES);
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

using lotus::v2::net::V2PeerProtocolHandler;

CService TestIp(uint32_t i) {
    struct in_addr s;
    s.s_addr = i;
    return CService(CNetAddr(s), Params().GetDefaultPort());
}

// The replies a peer was sent since the last call, by message type.
std::vector<std::pair<std::string, std::vector<uint8_t>>>
TakeSent(const Config &config, CNode &node) {
    std::vector<std::pair<std::string, std::vector<uint8_t>>> sent;
    V1TransportDeserializer deser(config, node.GetId());
    LOCK(node.cs_vSend);
    for (const auto &chunk : node.vSendMsg) {
        Span<const uint8_t> bytes{chunk};
        while (!bytes.empty()) {
            BOOST_REQUIRE_GE(deser.Read(config, bytes), 0);
            if (!deser.Complete()) {
                continue;
            }
            bool rejected = false;
            auto msg = deser.GetMessage(NodeClock::time_point{0us}, rejected);
            BOOST_REQUIRE(!rejected);
            const auto span = MakeUCharSpan(msg.m_recv);
            sent.emplace_back(msg.m_type,
                              std::vector<uint8_t>(span.begin(), span.end()));
        }
    }
    node.vSendMsg.clear();
    node.nSendSize = 0;
    return sent;
}

// What the handlers answered until now, computed as they computed it: from
// a copy of every coin of the state.
std::optional<std::vector<uint8_t>> CopiedRoots(const CBlockIndex &index) {
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    if (!GetV2BlockStateCoinsAndMonetary(index.GetBlockHash(),
                                         uint64_t(index.nHeight), coins,
                                         monetary)) {
        return std::nullopt;
    }
    lotus::v2::UtxoSet set;
    for (const auto &coin : coins) {
        if (!set.Insert(coin)) return std::nullopt;
    }
    lotus::v2::UtxoRootsMessage msg;
    std::string error;
    if (!lotus::v2::ExportUtxoRoots(set, GetActiveV2ChainId(),
                                    index.GetBlockHeader().ToV2Header(),
                                    monetary, msg, error)) {
        return std::nullopt;
    }
    return lotus::v2::EncodeUtxoRootsMessage(msg);
}

std::optional<std::vector<uint8_t>>
CopiedShard(const CBlockIndex &index, const lotus::v2::GetUtxoShardRequest &req) {
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    if (!GetV2BlockStateCoinsAndMonetary(index.GetBlockHash(),
                                         uint64_t(index.nHeight), coins,
                                         monetary)) {
        return std::nullopt;
    }
    lotus::v2::UtxoSet set;
    for (const auto &coin : coins) {
        if (!set.Insert(coin)) return std::nullopt;
    }
    lotus::v2::UtxoShardMessage msg;
    std::string error;
    std::vector<uint8_t> payload;
    if (!lotus::v2::ExportUtxoShard(set, req.pivot_block_id, req.prefix_depth,
                                    req.prefix_bits, msg, error) ||
        !lotus::v2::EncodeUtxoShardMessage(msg, payload, error)) {
        return std::nullopt;
    }
    return payload;
}

std::optional<std::vector<uint8_t>> CopiedUndo(ChainstateManager &chainman,
                                               const CBlockIndex &index) {
    CBlock block;
    if (!chainman.m_blockman.ReadBlock(block, index)) return std::nullopt;
    std::vector<lotus::v2::Coin> parent_coins;
    lotus::v2::MonetaryState parent_monetary;
    if (!GetV2BlockStateCoinsAndMonetary(index.pprev->GetBlockHash(),
                                         uint64_t(index.pprev->nHeight),
                                         parent_coins, parent_monetary)) {
        return std::nullopt;
    }
    struct Less {
        bool operator()(const lotus::v2::Outpoint &a,
                        const lotus::v2::Outpoint &b) const {
            if (a.tx_id != b.tx_id) return a.tx_id < b.tx_id;
            return a.index < b.index;
        }
    };
    std::map<lotus::v2::Outpoint, lotus::v2::Coin, Less> view;
    for (const auto &c : parent_coins) view.emplace(c.outpoint, c);
    std::set<lotus::v2::Outpoint, Less> created;
    for (const auto &ptx : block.vtx) {
        lotus::v2::Hash txid{};
        std::memcpy(txid.data(), ptx->GetId().begin(), 32);
        for (size_t j = 0; j < ptx->vout.size(); ++j) {
            if (ptx->vout[j].scriptPubKey.IsUnspendable()) continue;
            if (!ptx->vout[j].ToV2Output().IsBurn()) {
                created.insert({txid, static_cast<uint32_t>(j)});
            }
        }
    }
    lotus::v2::BlockUndoMessage msg;
    std::memcpy(msg.block_id.data(), index.GetBlockHash().begin(), 32);
    msg.parent_monetary_state = lotus::v2::EncodeMonetaryState(parent_monetary);
    for (const auto &ptx : block.vtx) {
        if (ptx->IsCoinBase()) continue;
        for (const auto &txin : ptx->vin) {
            if (txin.nFlags == 3) continue;
            lotus::v2::Outpoint op{};
            std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(), 32);
            op.index = txin.prevout.GetN();
            if (created.count(op)) continue;
            const auto it = view.find(op);
            if (it == view.end()) return std::nullopt;
            msg.prior_spent_coins.push_back(it->second);
        }
    }
    std::vector<uint8_t> payload;
    std::string error;
    if (!lotus::v2::EncodeBlockUndoMessage(msg, msg.prior_spent_coins.size(),
                                           payload, error)) {
        return std::nullopt;
    }
    return payload;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(utxo_serving_handler_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(served_replies_match_what_a_copy_of_the_coins_gave) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const Config &config = m_node.chainman->GetConfig();
    const Consensus::Params &params = config.GetChainParams().GetConsensus();

    // A chain whose last blocks spend coins: block 101 splits block 1's
    // coinbase into 40 outputs, and block 102 spends 30 of them, one of
    // them twice over (a child spending its parent in the same block).
    const std::vector<uint8_t> program{0x4e};
    const CScript funding_program(program.begin(), program.end());
    auto spend = [&](const COutPoint &prevout, Amount value, size_t outputs) {
        CMutableTransaction tx;
        tx.nVersion = 7;
        tx.nV2Lock = 0;
        CTxIn input(prevout);
        input.nFlags = 1;
        input.nPathIndex = 0;
        lotus::v2::BranchWitness witness;
        witness.script = program;
        input.vWitnesses = {witness};
        tx.vin.push_back(std::move(input));
        lotus::v2::Output output;
        output.value = value / SATOSHI;
        output.branches = {lotus::v2::BranchLeaf(program)};
        output.paths = {{0}};
        for (size_t i = 0; i < outputs; ++i) {
            tx.vout.push_back(CTxOut::FromV2Output(output));
        }
        return MakeTransactionRef(std::move(tx));
    };
    TxId block1_coinbase, split_txid;
    Amount funding_value, split_value;
    for (int height = 1; height <= 102; ++height) {
        auto block = PrepareBlock(config, m_node, funding_program);
        if (height == 1) {
            block1_coinbase = block->vtx[0]->GetId();
            funding_value = block->vtx[0]->GetValueOut();
        } else if (height == 101) {
            split_value = (funding_value - 50000 * SATOSHI) / 40;
            auto tx = spend(COutPoint(block1_coinbase, 0), split_value, 40);
            split_txid = tx->GetId();
            block->vtx.push_back(tx);
        } else if (height == 102) {
            for (uint32_t index = 0; index < 29; ++index) {
                block->vtx.push_back(spend(COutPoint(split_txid, index),
                                           split_value - 1000 * SATOSHI, 1));
            }
            auto parent = spend(COutPoint(split_txid, 29),
                                split_value - 1000 * SATOSHI, 1);
            CTransactionRef child;
            for (int64_t fee = 1000; fee < 20000; ++fee) {
                auto candidate = spend(COutPoint(parent->GetId(), 0),
                                       parent->GetValueOut() - fee * SATOSHI, 1);
                if (candidate->GetId() < parent->GetId()) {
                    child = candidate;
                    break;
                }
            }
            BOOST_REQUIRE(child);
            block->vtx.push_back(parent);
            block->vtx.push_back(child);
            std::sort(block->vtx.begin() + 1, block->vtx.end(),
                      [](const auto &a, const auto &b) {
                          return a->GetId() < b->GetId();
                      });
        }
        {
            LOCK(cs_main);
            block->hashMerkleRoot = BlockMerkleRoot(*block);
            block->hashStateRoot = ComputeV2BlockStateRoot(
                *block, block->hashPrevBlock, block->nHeight,
                m_node.chainman->ActiveTip()->GetMedianTimePast(), false);
            block->SetSize(::GetSerializeSize(*block));
        }
        while (!CheckProofOfWork(block->GetHash(), block->nBits, params)) {
            ++block->nNonce;
        }
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(block, true, true,
                                                       nullptr));
    }

    auto connman = std::make_unique<ConnmanTestMsg>(config, 0x5151, 0x5152,
                                                    *m_node.addrman);
    PeerManager::Options peer_opts;
    peer_opts.deterministic_rng = true;
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                     *m_node.chainman, *m_node.mempool,
                                     /*avalanche=*/nullptr, peer_opts);
    CConnman::Options options;
    options.m_msgproc = {peerman.get()};
    options.nSendBufferMaxSize = 64 * 1024 * 1024;
    connman->Init(options);
    V2PeerProtocolHandler *handler = peerman->GetV2ProtocolHandler();
    BOOST_REQUIRE(handler);

    CNode peer(/*id=*/1201, /*sock=*/nullptr,
               CAddress(TestIp(0xa0b0c071), NODE_NONE),
               /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
               /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
               ConnectionType::INBOUND, /*inbound_onion=*/false);
    connman->Handshake(peer, /*successfully_connected=*/true,
                       ServiceFlags(NODE_NETWORK | NODE_UTXO_SHARD),
                       ServiceFlags(NODE_NETWORK | NODE_UTXO_SHARD),
                       PROTOCOL_VERSION, /*relay_txs=*/true);
    handler->RegisterPeerNode(peer);
    BOOST_REQUIRE(peerman->SendMessages(config, &peer));
    TakeSent(config, peer);

    std::atomic<bool> interrupt{false};
    auto when = std::chrono::microseconds{1'700'000'000'000'000};
    // One request, a window apart from the last, and the reply it got.
    auto ask = [&](const char *type, const std::vector<uint8_t> &payload,
                   const char *reply_type)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        when += 2s;
        DataStream ss{payload};
        peerman->ProcessMessage(config, peer, type, ss,
                                NodeClock::time_point{when}, interrupt);
        BOOST_REQUIRE(!peer.fDisconnect);
        std::optional<std::vector<uint8_t>> reply;
        for (auto &[sent_type, bytes] : TakeSent(config, peer)) {
            if (sent_type == reply_type) {
                BOOST_REQUIRE(!reply);
                reply = std::move(bytes);
            }
        }
        return reply;
    };

    std::vector<const CBlockIndex *> blocks;
    {
        LOCK(cs_main);
        const CChain &chain = m_node.chainman->ActiveChain();
        for (int height : {102, 101, 100, 60, 1}) {
            blocks.push_back(chain[height]);
        }
    }
    size_t compared = 0;
    for (const CBlockIndex *index : blocks) {
        lotus::v2::Hash id{};
        std::memcpy(id.data(), index->GetBlockHash().begin(), 32);

        // Asked twice: the second answer is the kept one.
        for (int round = 0; round < 2; ++round) {
            const auto expected = WITH_LOCK(cs_main, return CopiedRoots(*index));
            BOOST_REQUIRE(expected);
            const auto got = ask(NetMsgType::GETUTXOROOTS,
                                 lotus::v2::EncodeGetUtxoRootsRequest({id}),
                                 NetMsgType::UTXOROOTS);
            BOOST_CHECK(got == expected);
            ++compared;
        }

        std::vector<lotus::v2::GetUtxoShardRequest> shards;
        for (uint16_t s = 0; s < 256; ++s) {
            shards.push_back({id, 8, s});
        }
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(WITH_LOCK(cs_main, return GetV2BlockStateCoinsAndMonetary(
                                             index->GetBlockHash(),
                                             uint64_t(index->nHeight), coins,
                                             monetary)));
        for (size_t i = 0; i < coins.size(); i += 7) {
            const auto key = lotus::v2::OutpointKey(coins[i].outpoint);
            for (uint8_t depth : {9, 12, 16}) {
                shards.push_back(
                    {id, depth, lotus::v2::OutpointPrefixBits(key, depth)});
            }
        }
        for (const auto &req : shards) {
            const auto expected = WITH_LOCK(cs_main, return CopiedShard(*index, req));
            std::vector<uint8_t> payload;
            std::string error;
            BOOST_REQUIRE(lotus::v2::EncodeGetUtxoShardRequest(req, payload, error));
            const auto got =
                ask(NetMsgType::GETUTXOSHARD, payload, NetMsgType::UTXOSHARD);
            BOOST_CHECK(got == expected);
            ++compared;
        }

        if (index->nHeight > 1) {
            for (int round = 0; round < 2; ++round) {
                const auto expected = WITH_LOCK(
                    cs_main, return CopiedUndo(*m_node.chainman, *index));
                BOOST_REQUIRE(expected);
                const auto got = ask(NetMsgType::GETBLOCKUNDO,
                                     lotus::v2::EncodeGetBlockUndoRequest({id}),
                                     NetMsgType::BLOCKUNDO);
                BOOST_CHECK(got == expected);
                ++compared;
            }
        }
    }
    // Block 102's undo carries the coins its 30 transactions spent from
    // block 101's split (the child's input is its parent's coin, made in
    // the same block, and is left out).
    {
        lotus::v2::Hash id{};
        std::memcpy(id.data(), blocks[0]->GetBlockHash().begin(), 32);
        const auto got = ask(NetMsgType::GETBLOCKUNDO,
                             lotus::v2::EncodeGetBlockUndoRequest({id}),
                             NetMsgType::BLOCKUNDO);
        BOOST_REQUIRE(got);
        lotus::v2::BlockUndoMessage undo;
        std::string error;
        BOOST_REQUIRE(lotus::v2::DecodeBlockUndoMessage(*got, 30, undo, error));
        BOOST_CHECK_EQUAL(undo.prior_spent_coins.size(), 30U);
    }
    BOOST_CHECK_GT(compared, 5U * 256U);

    peerman->FinalizeNode(config, peer);
}

BOOST_FIXTURE_TEST_CASE(read_block_state_tree_releases_utxo_mutex_before_callback,
                        TestChain100Setup) {
    const CBlockIndex *tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveTip());
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE_GT(tip->nHeight, 0);
    const BlockHash tip_hash = tip->GetBlockHash();
    const uint64_t tip_height = uint64_t(tip->nHeight);

    // Inside the ReadBlockStateTree callback, another thread calling
    // GetV2CommittedMonetaryState must not block on g_v2_utxo_mutex.
    std::future_status status = std::future_status::timeout;
    bool concurrent_ok = false;
    const bool read_ok = ReadBlockStateTree(
        tip_hash, tip_height,
        [&](const std::shared_ptr<const lotus::v2::SmtNode> &root,
            const lotus::v2::MonetaryState &) {
            BOOST_REQUIRE(root != nullptr);
            std::promise<bool> done;
            auto fut = done.get_future();
            std::thread probe([&] {
                lotus::v2::MonetaryState mon;
                done.set_value(GetV2CommittedMonetaryState(tip_hash, tip_height, mon));
            });
            status = fut.wait_for(std::chrono::seconds(2));
            if (status == std::future_status::ready) {
                concurrent_ok = fut.get();
                probe.join();
            } else {
                // Detach on timeout so the test fails instead of hanging on join.
                probe.detach();
            }
        });
    BOOST_REQUIRE(read_ok);
    BOOST_REQUIRE(status == std::future_status::ready);
    BOOST_CHECK(concurrent_ok);
}

BOOST_AUTO_TEST_SUITE_END()
