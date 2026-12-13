// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Port of the conversions and node accessors of
// chronik/chronik-cpp/chronik_bridge.cpp to the native Host interface.

#include <hosts/abc/abc_host.h>

#include <chronik/native/http.h>
#include <chronik/native/tx/legacy_tx.h>
#include <ext/lotus_v2/groups/groups.h>
#include <ext/lotus_v2/types.h>

#include <blockindex.h>
#include <chain.h>
#include <chainparams.h>
#include <clientversion.h>
#include <common/messages.h>
#include <crypto/sha256.h>
#include <feerate.h>
#include <logging.h>
#include <node/blockstorage.h>
#include <protocol.h>
#include <node/coin.h>
#include <node/context.h>
#include <node/kernel_notifications.h>
#include <node/transaction.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <shutdown.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <txmempool.h>
#include <undo.h>
#include <util/fs.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <set>
#include <source_location>
#include <stdexcept>

using common::TransactionErrorString;
using node::TransactionError;

// Every transaction the node's peers relay can be broadcast through Chronik:
// Chronik's own copy of the relay limit must be the node's.
static_assert(chronik::native::MAX_RELAY_TX_SIZE == MAX_PROTOCOL_MESSAGE_LENGTH,
              "Chronik's relay transaction size differs from the node's");

namespace chronik::native::abc {

namespace {

/** Deserialization stream over a hosts::FlatFileCursor. */
class CursorStream {
public:
    explicit CursorStream(hosts::FlatFileCursor &cursor) : m_cursor{cursor} {}

    void read(Span<std::byte> dst) {
        m_cursor.Read(
            std::span(reinterpret_cast<uint8_t *>(dst.data()), dst.size()));
    }
    void ignore(size_t num_bytes) { m_cursor.Skip(num_bytes); }

    template <typename T> CursorStream &operator>>(T &&obj) {
        ::Unserialize(*this, obj);
        return *this;
    }

private:
    hosts::FlatFileCursor &m_cursor;
};

/**
 * Deserialize obj at pos of a cached file. False if the file isn't cached
 * (the node may still append to it) or the read fails: the caller then
 * reads through BlockManager, which also reports any error.
 */
template <typename T>
bool ReadCached(hosts::FlatFileReadCache &cache, hosts::FlatFileKind kind,
                uint32_t file_num, uint64_t pos, T &obj) {
    std::shared_ptr<const hosts::CachedFlatFile> file =
        cache.Acquire(kind, file_num);
    if (!file) {
        return false;
    }
    try {
        hosts::FlatFileCursor cursor(std::move(file), pos);
        CursorStream stream{cursor};
        stream >> obj;
        return true;
    } catch (const std::exception &) {
        obj = T{};
        return false;
    }
}

Hash32 ToHash(const uint256 &h) {
    Hash32 out;
    std::memcpy(out.b.data(), h.begin(), 32);
    return out;
}

uint256 FromHash(const Hash32 &h) {
    uint256 out;
    std::memcpy(out.begin(), h.b.data(), 32);
    return out;
}

/** Whether the node's outputs have Lotus V2 native-output fields. */
template <typename TxOutT>
constexpr bool kV2Outputs = requires(const TxOutT &o) { o.vBranches; };

/**
 * Script of an output as Chronik indexes it: the node's scriptPubKey. A
 * Lotus V2 output's is its wire encoding, 0x6a-prefixed for a burn
 * (CTxOut::V2ScriptPubKey, set when the node reads the output).
 */
template <typename TxOutT> Bytes OutputScript(const TxOutT &output) {
    if constexpr (requires { output.vBranches; output.ToV2Output(); }) {
        if (output.scriptPubKey.empty() && !output.vBranches.empty()) {
            const CScript script = TxOutT::V2ScriptPubKey(output.ToV2Output());
            return Bytes(script.begin(), script.end());
        }
    }
    return Bytes(output.scriptPubKey.begin(), output.scriptPubKey.end());
}

/**
 * Script of an input as Chronik indexes it: a Lotus V2 input with an empty
 * scriptSig shows its coinbase data (coinbase inputs) or the script of its
 * first branch witness, like the Rust bridge's BridgeTxInputScript.
 */
template <typename TxInT> Bytes InputScript(const TxInT &input) {
    if constexpr (requires {
                      input.vCoinbaseData;
                      input.vWitnesses;
                      input.nFlags;
                  }) {
        if (input.scriptSig.empty()) {
            if (input.nFlags == 2 && !input.vCoinbaseData.empty()) {
                return Bytes(input.vCoinbaseData.begin(),
                             input.vCoinbaseData.end());
            }
            if (!input.vWitnesses.empty() &&
                !input.vWitnesses[0].script.empty()) {
                return Bytes(input.vWitnesses[0].script.begin(),
                             input.vWitnesses[0].script.end());
            }
        }
    }
    return Bytes(input.scriptSig.begin(), input.scriptSig.end());
}

/** Lotus mint inputs (flags 3) name a token and spend no coin. */
template <typename TxInT> bool IsMintInput(const TxInT &input) {
    if constexpr (requires { input.nFlags; }) {
        return input.nFlags == 3;
    }
    return false;
}

/**
 * The state root of a Lotus V2 HAS_STATE output, or empty: the Rust
 * make_tx_proto's v2_state_root.
 */
Bytes V2StateRoot(ByteView script) {
    const std::optional<lotus_v2::Output> out =
        lotus_v2::DecodeV2OutputScript(script);
    if (!out || !out->HasState()) {
        return {};
    }
    return Bytes(out->state_root.b.begin(), out->state_root.b.end());
}

/** The token a Lotus V2 indexed output script carries, if any. */
std::optional<Hash32> V2TokenId(ByteView script) {
    const std::optional<lotus_v2::Output> out =
        lotus_v2::DecodeV2OutputScript(script);
    if (!out || !out->HasToken()) {
        return std::nullopt;
    }
    return out->token_id;
}

/**
 * Fill the facts a Lotus V2 output's frame holds (state root, token) for a
 * transaction's own outputs.
 */
void FillV2OutputFacts(Tx &tx) {
    if (tx.version < 7) return;
    if constexpr (kV2Outputs<CTxOut>) {
        for (TxOutput &output : tx.outputs) {
            output.state_root = V2StateRoot(output.script);
            output.token_id = V2TokenId(output.script);
        }
    }
}

TxOutput ConvertOutput(const CTxOut &output) {
    return TxOutput{
        .sats = output.nValue / Amount::satoshi(),
        .script = OutputScript(output),
    };
}

Coin ConvertCoin(const ::Coin &coin) {
    const int32_t height =
        coin.GetHeight() == 0x7fff'ffff ? -1 : int32_t(coin.GetHeight());
    Coin out{
        .output = ConvertOutput(coin.GetTxOut()),
        .height = height,
        .is_coinbase = coin.IsCoinBase(),
        .is_legacy = coin.IsLegacy(),
    };
    if (!out.is_legacy) {
        out.output.token_id = V2TokenId(out.output.script);
    }
    return out;
}

size_t GetFirstBlockTxOffset(const CBlock &block, size_t block_data_pos) {
    // The u32 transaction count precedes the first transaction's frame.
    return block_data_pos + ::GetSerializeSize(CBlockHeader()) +
           BLOCK_TX_COUNT_SIZE;
}

size_t GetFirstUndoOffset(const CBlock &block, size_t block_undo_pos) {
    // -1 because coinbase txs don't have undo data.
    return block_undo_pos + GetSizeOfCompactSize(block.vtx.size() - 1);
}

/**
 * An input as the node has it, without its spent coin: every input of the
 * transaction, in the node's order, a mint input marked.
 */
TxInput ConvertInput(const CTxIn &input) {
    TxInput in;
    in.prev_out.txid = ToHash(input.prevout.GetTxId());
    in.prev_out.out_idx = input.prevout.GetN();
    in.script = InputScript(input);
    in.sequence = input.nSequence;
    in.expired_spend = input.IsExpiredSpend();
    in.is_mint = IsMintInput(input);
    return in;
}

} // namespace

Tx ConvertTx(bool is_coinbase, const CTransaction &tx,
             const std::vector<::Coin> &spent_coins) {
    Tx out;
    out.txid = ToHash(tx.GetId());
    out.version = int32_t(tx.nVersion);
    out.inputs.reserve(tx.vin.size());
    for (size_t idx = 0; idx < tx.vin.size(); ++idx) {
        TxInput in = ConvertInput(tx.vin[idx]);
        if (in.is_mint) {
            // A mint input spends no coin; the node's spent-coin record at
            // its index is a placeholder (MintInputCoin), so none is set.
        } else if (!is_coinbase) {
            if (idx >= spent_coins.size()) {
                throw std::runtime_error("Missing coin for input");
            }
            in.coin = ConvertCoin(spent_coins[idx]);
        } else {
            // The Rust bridge passes an empty coin for coinbase inputs.
            in.coin = Coin{};
        }
        out.inputs.push_back(std::move(in));
    }
    out.outputs.reserve(tx.vout.size());
    for (const CTxOut &output : tx.vout) {
        out.outputs.push_back(ConvertOutput(output));
    }
    FillV2OutputFacts(out);
    out.locktime = tx.nLockTime;
    // The size of the transaction's own bytes.
    out.wire_size = uint32_t(::GetSerializeSize(tx));
    if constexpr (kV2Outputs<CTxOut>) {
        // Keep the node's bytes for /raw-tx of a mempool tx, which has no
        // block file to load them from.
        if (tx.nVersion == 7) {
            DataStream wire{};
            wire << tx;
            const auto bytes = MakeUCharSpan(wire);
            out.raw.assign(bytes.begin(), bytes.end());
        }
    }
    return out;
}

BlockInfo ConvertBlockInfo(const CBlockIndex &bindex) {
    BlockInfo info;
    info.hash = ToHash(bindex.GetBlockHash());
    if (bindex.pprev) {
        info.prev_hash = ToHash(bindex.pprev->GetBlockHash());
    }
    info.height = bindex.nHeight;
    info.n_bits = bindex.nBits;
    info.timestamp = bindex.GetBlockTime();
    info.file_num = uint32_t(bindex.nFile);
    info.data_pos = bindex.nDataPos;
    info.undo_pos = bindex.nUndoPos;
    return info;
}

Block ConvertBlock(const CBlock &block, const CBlockUndo &block_undo,
                   const CBlockIndex &bindex) {
    AssertLockNotHeld(::cs_main);
    Block out;
    {
        LOCK(::cs_main);
        out.info = ConvertBlockInfo(bindex);
    }
    // Like the Rust bridge, the block's own header fields are authoritative.
    out.info.hash = ToHash(block.GetHash());
    out.info.prev_hash = ToHash(block.hashPrevBlock);
    out.info.n_bits = block.nBits;
    out.info.timestamp = block.GetBlockTime();
    out.info.size = ::GetSerializeSize(block);

    size_t data_pos = GetFirstBlockTxOffset(block, out.info.data_pos);
    size_t undo_pos = 0;
    // Set undo offset; for the genesis block leave it at 0
    if (bindex.nHeight > 0) {
        undo_pos = GetFirstUndoOffset(block, out.info.undo_pos);
    }

    static const std::vector<::Coin> NO_COINS;
    out.txs.reserve(block.vtx.size());
    for (size_t tx_idx = 0; tx_idx < block.vtx.size(); ++tx_idx) {
        const bool is_coinbase = tx_idx == 0;
        // Genesis blocks are never connected through ConnectBlock and have no
        // CBlockUndo, even when they carry symbolic extra transactions.
        const bool has_undo = bindex.nHeight > 0 && !is_coinbase;
        const CTransaction &tx = *block.vtx[tx_idx];
        if (has_undo && tx_idx - 1 >= block_undo.vtxundo.size()) {
            throw std::runtime_error("Missing undo data for tx");
        }
        const std::vector<::Coin> &spent_coins =
            has_undo ? block_undo.vtxundo[tx_idx - 1].vprevout : NO_COINS;
        BlockTx btx;
        btx.tx = std::make_shared<const Tx>(
            ConvertTx(!has_undo, tx, spent_coins));
        const uint64_t tx_size = ::GetSerializeSize(tx);
        // Each transaction's bytes follow its frame length.
        data_pos += GetSizeOfCompactSize(tx_size);
        btx.data_pos = data_pos;
        btx.undo_pos = has_undo ? undo_pos : 0;
        out.txs.push_back(std::move(btx));

        data_pos += tx_size;
        if (has_undo) {
            undo_pos += ::GetSerializeSize(block_undo.vtxundo[tx_idx - 1]);
        }
    }
    return out;
}

Bytes SerializeHeader(const CBlockIndex &bindex) {
    DataStream ser_header{};
    ser_header << bindex.GetBlockHeader();
    const auto span = MakeUCharSpan(ser_header);
    return Bytes(span.begin(), span.end());
}

AbcHost::AbcHost(const node::NodeContext &node, HostCapabilities caps)
    : m_node{node}, m_caps{std::move(caps)} {
    Assert(m_node.chainman);
    Assert(m_node.mempool);
    node::BlockManager &blockman = m_node.chainman->m_blockman;
    m_file_cache = std::make_unique<hosts::FlatFileReadCache>(
        hosts::FlatFileReadCache::Hooks{
            .file_path =
                [&blockman](hosts::FlatFileKind kind, uint32_t file_num) {
                    const FlatFilePos pos(int(file_num), 0);
                    return fs::PathToString(
                        kind == hosts::FlatFileKind::BLOCK
                            ? blockman.GetBlockPosFilename(pos)
                            : blockman.GetUndoPosFilename(pos));
                },
            // rev N is cached once blk N is complete: undo data can still be
            // appended to it (a reorg connecting blocks stored in blk N), but
            // pread reads the file's current contents and the bytes of
            // undo data already written never change.
            .may_append =
                [&blockman](hosts::FlatFileKind, uint32_t file_num) {
                    return blockman.MayAppendToBlockFile(int(file_num));
                },
        });
    m_unlink_callback = blockman.RegisterUnlinkFilesCallback(
        [cache = m_file_cache.get()](const std::set<int> &files) {
            for (const int file_num : files) {
                cache->Invalidate(uint32_t(file_num));
            }
        });
}

AbcHost::~AbcHost() {
    m_node.chainman->m_blockman.UnregisterUnlinkFilesCallback(
        m_unlink_callback);
}

hosts::FlatFileCacheStats AbcHost::FileCacheStats() const {
    return m_file_cache->Stats();
}

const CBlockIndex *AbcHost::LookupIndex(const BlockHash &hash) const {
    ::BlockHash block_hash{FromHash(hash)};
    return WITH_LOCK(
        cs_main,
        return m_node.chainman->m_blockman.LookupBlockIndex(block_hash));
}

std::optional<BlockInfo> AbcHost::ActiveTip() const {
    LOCK(cs_main);
    const CBlockIndex *tip = m_node.chainman->ActiveTip();
    if (!tip) {
        return std::nullopt;
    }
    return ConvertBlockInfo(*tip);
}

std::optional<BlockInfo> AbcHost::LookupBlock(const BlockHash &hash) const {
    LOCK(cs_main);
    const CBlockIndex *pindex =
        m_node.chainman->m_blockman.LookupBlockIndex(::BlockHash{FromHash(hash)});
    if (!pindex) {
        return std::nullopt;
    }
    return ConvertBlockInfo(*pindex);
}

std::optional<BlockInfo> AbcHost::ActiveAtHeight(int32_t height) const {
    LOCK(cs_main);
    const CBlockIndex *pindex =
        m_node.chainman->GetChainstateForIndexing().m_chain[height];
    if (!pindex) {
        return std::nullopt;
    }
    return ConvertBlockInfo(*pindex);
}

std::optional<BlockInfo> AbcHost::FindFork(const BlockHash &hash) const {
    LOCK(cs_main);
    const CBlockIndex *pindex =
        m_node.chainman->m_blockman.LookupBlockIndex(::BlockHash{FromHash(hash)});
    if (!pindex) {
        return std::nullopt;
    }
    const CBlockIndex *fork =
        m_node.chainman->GetChainstateForIndexing().m_chain.FindFork(pindex);
    if (!fork) {
        return std::nullopt;
    }
    return ConvertBlockInfo(*fork);
}

BlockHash AbcHost::GenesisHash() const {
    return ToHash(m_node.chainman->GetParams().GenesisBlock().GetHash());
}

Bytes AbcHost::RawHeader(const BlockInfo &info) const {
    LOCK(cs_main);
    const CBlockIndex *pindex = m_node.chainman->m_blockman.LookupBlockIndex(
        ::BlockHash{FromHash(info.hash)});
    if (!pindex) {
        throw std::runtime_error("Block index not found");
    }
    return SerializeHeader(*pindex);
}

std::vector<Bytes> AbcHost::RawHeadersByRange(int32_t start,
                                              int32_t end) const {
    std::vector<Bytes> headers;
    if (start < 0 || end < start) {
        return headers;
    }
    LOCK(cs_main);
    for (int32_t height = start; height <= end; ++height) {
        const CBlockIndex *pindex =
            m_node.chainman->GetChainstateForIndexing().m_chain[height];
        if (!pindex) {
            // Partial results allowed: following heights don't exist either.
            break;
        }
        headers.push_back(SerializeHeader(*pindex));
    }
    return headers;
}

std::unique_ptr<CBlockUndo>
AbcHost::LoadBlockUndo(const CBlockIndex &bindex) const {
    auto block_undo = std::make_unique<CBlockUndo>();
    // Genesis block doesn't have undo data
    if (bindex.nHeight > 0) {
        if (!m_node.chainman->m_blockman.ReadBlockUndo(*block_undo, bindex)) {
            return nullptr;
        }
    }
    return block_undo;
}

Block AbcHost::LoadBlock(const BlockInfo &info) const {
    const CBlockIndex *pindex = LookupIndex(info.hash);
    if (!pindex) {
        throw std::runtime_error("Block index not found");
    }
    CBlock block;
    if (!m_node.chainman->m_blockman.ReadBlock(block, *pindex)) {
        throw std::runtime_error("Reading block data failed");
    }
    std::unique_ptr<CBlockUndo> undo = LoadBlockUndo(*pindex);
    if (!undo) {
        throw std::runtime_error("Reading block undo data failed");
    }
    return ConvertBlock(block, *undo, *pindex);
}

Tx AbcHost::LoadTx(uint32_t file_num, uint64_t data_pos,
                   uint64_t undo_pos) const {
    CMutableTransaction tx;
    CTxUndo txundo{};
    const bool is_coinbase = undo_pos == 0;
    if (!ReadCached(*m_file_cache, hosts::FlatFileKind::BLOCK, file_num,
                    data_pos, tx) &&
        !m_node.chainman->m_blockman.ReadTxFromDisk(
            tx, FlatFilePos(file_num, data_pos))) {
        throw std::runtime_error("Reading tx data from disk failed");
    }
    if (!is_coinbase) {
        if (!ReadCached(*m_file_cache, hosts::FlatFileKind::UNDO, file_num,
                        undo_pos, txundo) &&
            !m_node.chainman->m_blockman.ReadTxUndoFromDisk(
                txundo, FlatFilePos(file_num, undo_pos))) {
            throw std::runtime_error("Reading tx undo data from disk failed");
        }
    }
    return ConvertTx(is_coinbase, CTransaction(std::move(tx)), txundo.vprevout);
}

Bytes AbcHost::LoadRawTx(uint32_t file_num, uint64_t data_pos) const {
    CMutableTransaction tx;
    if (!ReadCached(*m_file_cache, hosts::FlatFileKind::BLOCK, file_num,
                    data_pos, tx) &&
        !m_node.chainman->m_blockman.ReadTxFromDisk(
            tx, FlatFilePos(file_num, data_pos))) {
        throw std::runtime_error("Reading tx data from disk failed");
    }
    DataStream raw_tx{};
    raw_tx << tx;
    const auto span = MakeUCharSpan(raw_tx);
    return Bytes(span.begin(), span.end());
}

DecodedTx AbcHost::DecodeRawTx(std::span<const uint8_t> raw) const {
    // Same decoder and error texts as the Rust Chronik (TxMut::deser), which
    // also accepts trailing bytes.
    LegacyTxDecodeResult decoded = DecodeLegacyTx(raw);
    DecodedTx out;
    const bool native_v7 = kV2Outputs<CTxOut> && raw.size() >= 4 &&
                           raw[0] == 7 && raw[1] == 0 && raw[2] == 0 &&
                           raw[3] == 0;
    if (decoded.error && !native_v7) {
        out.error = *decoded.error;
        return out;
    }
    out.ok = true;
    out.tx = std::move(decoded.tx);
    out.tx.raw = Bytes(raw.begin(), raw.end());
    if constexpr (kV2Outputs<CTxOut>) {
        // Lotus V2 (Rust ChronikBridge::decode_raw_tx): a native V2 tx has
        // no legacy-shaped fields, so the node's own decoding of the raw
        // bytes gives its inputs, outputs and txid, as indexed once it is
        // broadcast; its coins are looked up afterwards.
        std::optional<CMutableTransaction> node_tx;
        try {
            DataStream raw_stream{MakeByteSpan(raw)};
            CMutableTransaction mtx;
            raw_stream >> mtx;
            node_tx = std::move(mtx);
        } catch (const std::exception &e) {
            if (native_v7) {
                out.ok = false;
                out.error = e.what();
                return out;
            }
        }
        if (node_tx) {
            const CTransaction ctx{std::move(*node_tx)};
            Tx tx = ConvertTx(/*is_coinbase=*/true, ctx, {});
            // Coins unresolved: looked up when broadcast.
            tx.inputs.clear();
            for (const CTxIn &input : ctx.vin) {
                tx.inputs.push_back(ConvertInput(input));
            }
            tx.raw = std::move(out.tx.raw);
            out.tx = std::move(tx);
            return out;
        }
        // Not a node tx: like the Rust bridge, the txid the node computes
        // for the legacy-shaped fields, built without reserializing them.
        CMutableTransaction mtx;
        mtx.nVersion = out.tx.version;
        mtx.nLockTime = out.tx.locktime;
        for (const TxInput &in : out.tx.inputs) {
            mtx.vin.emplace_back(COutPoint(::TxId(FromHash(in.prev_out.txid)),
                                           in.prev_out.out_idx),
                                 CScript(in.script.begin(), in.script.end()),
                                 in.sequence);
        }
        for (const TxOutput &o : out.tx.outputs) {
            mtx.vout.emplace_back(o.sats * SATOSHI,
                                  CScript(o.script.begin(), o.script.end()));
        }
        out.tx.txid = ToHash(CTransaction(mtx).GetId());
        FillV2OutputFacts(out.tx);
    } else {
        // The txid is that of the decoded fields.
        const Bytes ser = SerializeLegacyTx(out.tx);
        DataStream stream{MakeByteSpan(ser)};
        CMutableTransaction mtx;
        stream >> mtx;
        out.tx.txid = ToHash(CTransaction(mtx).GetId());
    }
    return out;
}

SpentCoinLookup AbcHost::LookupSpentCoins(Tx &tx) const {
    SpentCoinLookup result;
    LOCK(cs_main);
    CCoinsViewCache &coins_cache =
        m_node.chainman->GetChainstateForIndexing().CoinsTip();
    CCoinsViewMemPool coin_view(&coins_cache, *m_node.mempool);
    for (TxInput &input : tx.inputs) {
        if (input.is_mint) {
            // Names a token, not a coin.
            continue;
        }
        const COutPoint outpoint(::TxId(FromHash(input.prev_out.txid)),
                                 input.prev_out.out_idx);
        // Remember if coin was already cached
        const bool had_cached = coins_cache.HaveCoinInCache(outpoint);
        std::optional<::Coin> coin{coin_view.GetCoin(outpoint)};
        if (!coin) {
            result.not_found.push_back(input.prev_out);
            continue;
        }
        if (!had_cached) {
            result.to_uncache.push_back(input.prev_out);
        }
        input.coin = ConvertCoin(*coin);
    }
    return result;
}

void AbcHost::UncacheCoins(std::span<const OutPoint> outpoints) const {
    LOCK(cs_main);
    CCoinsViewCache &coins_cache =
        m_node.chainman->GetChainstateForIndexing().CoinsTip();
    for (const OutPoint &outpoint : outpoints) {
        coins_cache.Uncache(
            COutPoint(::TxId(FromHash(outpoint.txid)), outpoint.out_idx));
    }
}

BroadcastResult AbcHost::Broadcast(std::span<const uint8_t> raw,
                                   int64_t max_fee_sats) const {
    BroadcastResult result;
    try {
        DataStream stream{MakeByteSpan(raw)};
        CMutableTransaction tx;
        stream >> tx;
        CTransactionRef tx_ref = MakeTransactionRef(tx);
        std::string err_str;
        // wait_callback is false because this would deadlock; the core calls
        // SyncWithIndexer() after broadcasting instead.
        // max_fee_sats is a fixed amount per byte. Where the node requires
        // an indexed fee, admission caps the fee at a multiple of that
        // instead (MempoolAdmissionLimits).
        TransactionError error = node::BroadcastTransaction(
            m_node, tx_ref, err_str, max_fee_sats * Amount::satoshi(),
            /*relay=*/true, /*wait_callback=*/false,
            /*use_rpc_admission_queue=*/false,
            DEFAULT_MAX_INDEXED_FEE_MULTIPLE);
        if (error != TransactionError::OK) {
            bilingual_str tx_error_msg = TransactionErrorString(error);
            result.error =
                err_str.empty()
                    ? tx_error_msg.original
                    : strprintf("%s: %s", tx_error_msg.original, err_str);
            return result;
        }
        result.ok = true;
        result.txid = ToHash(tx_ref->GetId());
    } catch (const V2StateCacheError &failure) {
        // The node's own tree store failed: not the transaction's fault.
        result.error = failure.what();
        StopOnTreeStore(failure);
    } catch (const std::exception &e) {
        result.error = e.what();
    }
    return result;
}

void AbcHost::StopOnTreeStore(const V2StateCacheError &failure) const {
    if (m_node.notifications) {
        StopOnTreeStoreFailure(*m_node.notifications, failure);
    }
}

int64_t AbcHost::CalcMaxFee(size_t tx_size) const {
    const int64_t rate =
        node::DEFAULT_MAX_RAW_TX_FEE_RATE.GetFeePerK() / SATOSHI;
    return CFeeRate(rate * SATOSHI).GetFee(tx_size) / SATOSHI;
}

std::optional<FeeRateInfo> AbcHost::MempoolFeeRate(const TxId &txid) const {
    if (!m_node.mempool) {
        return std::nullopt;
    }
    AssertLockNotHeld(m_node.mempool->cs);
    LOCK(m_node.mempool->cs);
    auto iter = m_node.mempool->GetIter(::TxId{FromHash(txid)});
    if (!iter) {
        return std::nullopt;
    }
    return FeeRateInfo{
        .sats_per_kb =
            (**iter)->GetModifiedFeeRate().GetFeePerK() / Amount::satoshi(),
        .vsize = uint32_t((**iter)->GetTxVirtualSize()),
    };
}

int64_t AbcHost::EstimateFeeRateSatsPerKb() const {
    if (!m_node.mempool) {
        return -1;
    }
    return m_node.mempool->estimateFee().GetFeePerK() / Amount::satoshi();
}

std::optional<IndexedFeeRate> AbcHost::GetIndexedFeeRate() const {
    if (!m_node.chainman) {
        return std::nullopt;
    }
    try {
        // One tip under one lock: the rate, its height and its block id all
        // belong to the same block.
        LOCK(cs_main);
        const CBlockIndex *tip = m_node.chainman->ActiveTip();
        const V2IndexedFeeRate rate = GetV2IndexedFeeRate(tip);
        IndexedFeeRate out{
            rate.atoms_per_kcu, uint64_t(rate.height),
            rate.floor_atoms_per_kcu, rate.dust_limit_atoms,
            lotus::v2::MonetaryInteger(rate.rent.per_block).str()};
        std::copy_n(tip->GetBlockHash().begin(), 32, out.block_id.begin());
        return out;
    } catch (const V2StateCacheError &failure) {
        StopOnTreeStore(failure);
        return std::nullopt;
    } catch (const std::runtime_error &) {
        // The tip cannot be priced: report no rate.
        return std::nullopt;
    }
}

std::optional<NextBlockSizeLimit> AbcHost::GetNextBlockSizeLimit() const {
    if (!m_node.chainman) {
        return std::nullopt;
    }
    LOCK(cs_main);
    const CBlockIndex *tip{m_node.chainman->ActiveTip()};
    if (!tip) {
        return std::nullopt;
    }
    const lotus::v2::BlockSizeLimitInfo info{
        m_node.chainman->m_blockman.NextBlockSizeLimit(tip)};
    return NextBlockSizeLimit{info.limit, info.median, info.window_blocks,
                              uint64_t(tip->nHeight)};
}

std::optional<CoinLifespan> AbcHost::GetCoinLifespan() const {
    if (!m_node.chainman) {
        return std::nullopt;
    }
    const Consensus::Params &consensus = m_node.chainman->GetConsensus();
    const lotus::v2::UtxoLifespanParams &lifespan = consensus.utxoLifespan;
    LOCK(cs_main);
    const CBlockIndex *tip = m_node.chainman->ActiveTip();
    if (!tip) {
        return std::nullopt;
    }
    return CoinLifespan{
        .height = uint64_t(tip->nHeight),
        .target_block_interval_seconds =
            uint32_t(consensus.nPowTargetSpacing),
        .min_blocks = lifespan.min_blocks,
        .max_blocks = lifespan.max_blocks,
    };
}

std::vector<std::optional<uint64_t>>
AbcHost::CoinExpiryHeights(std::span<const OutPoint> outpoints) const {
    std::vector<std::optional<uint64_t>> result(outpoints.size());
    if (!m_node.chainman || outpoints.empty()) {
        return result;
    }
    LOCK(cs_main);
    CCoinsViewCache &coins_cache =
        m_node.chainman->GetChainstateForIndexing().CoinsTip();
    for (size_t i = 0; i < outpoints.size(); ++i) {
        const COutPoint outpoint(::TxId(FromHash(outpoints[i].txid)),
                                 outpoints[i].out_idx);
        // A lookup must not grow the node's coin cache.
        const bool had_cached = coins_cache.HaveCoinInCache(outpoint);
        if (const std::optional<::Coin> coin{coins_cache.GetCoin(outpoint)}) {
            // The node's own record of the coin, never a second formula.
            result[i] = coin->GetExpirationHeight();
        }
        if (!had_cached) {
            coins_cache.Uncache(outpoint);
        }
    }
    return result;
}

std::optional<Hash32> AbcHost::CoinTokenId(ByteView script) const {
    if constexpr (kV2Outputs<CTxOut>) {
        return V2TokenId(script);
    }
    return std::nullopt;
}

std::optional<bool>
AbcHost::IsFinalizedPreConsensus(const TxId &txid) const {
    if (!m_node.mempool) {
        return false;
    }
    AssertLockNotHeld(m_node.mempool->cs);
    return WITH_LOCK(m_node.mempool->cs,
                     return m_node.mempool->isAvalancheFinalizedPreConsensus(
                         ::TxId{FromHash(txid)}));
}

std::vector<bool> AbcHost::AreFrozen(const std::vector<TxId> &txids) const {
    std::vector<bool> frozen(txids.size(), false);
    if (!m_node.mempool || txids.empty()) {
        return frozen;
    }
    ::BlockHash tip;
    {
        LOCK(cs_main);
        const CBlockIndex *index = m_node.chainman->ActiveTip();
        if (!index) {
            return frozen;
        }
        tip = index->GetBlockHash();
    }
    // The newest complete frozen layer on the tip, the one the block
    // rebuilder reads: null without Snowstorm, while it is off for the tip,
    // and before the first freeze on it. Layers are immutable once
    // published, so the walk needs no lock.
    std::shared_ptr<const TemplateLayer> layer =
        WITH_LOCK(m_node.mempool->cs,
                  return m_node.mempool->Policy().LatestFrozenOverlay(tip));
    std::map<TxId, std::vector<size_t>> wanted;
    for (size_t i = 0; i < txids.size(); ++i) {
        wanted[txids[i]].push_back(i);
    }
    for (; layer && !wanted.empty(); layer = layer->prev) {
        for (const CTransactionRef &tx : layer->batch) {
            const auto it = wanted.find(ToHash(tx->GetId()));
            if (it == wanted.end()) {
                continue;
            }
            for (const size_t i : it->second) {
                frozen[i] = true;
            }
            wanted.erase(it);
        }
    }
    return frozen;
}

void AbcHost::SyncWithIndexer() const {
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
}

bool AbcHost::ShutdownRequested() const {
    return ::ShutdownRequested();
}

void AbcHost::FatalError(std::string_view log_msg,
                         std::string_view user_msg) const {
    m_node.chainman->GetNotifications().fatalError(
        std::string(log_msg), Untranslated(std::string(user_msg)));
}

void AbcHost::Log(LogLevel level, std::string_view msg) const {
    // All Chronik call sites share this source location, so rate limiting
    // applies a single quota to rate-limited Chronik logs, as in Rust.
    switch (level) {
        case LogLevel::Debug:
            if (!LogInstance().WillLogCategory(BCLog::CHRONIK)) {
                return;
            }
            [[fallthrough]];
        case LogLevel::InfoNoRateLimit:
            LogInstance().LogPrintStr(std::string(msg),
                                      std::source_location::current(),
                                      BCLog::LogFlags::NONE,
                                      BCLog::Level::Info,
                                      /*site=*/nullptr);
            return;
        case LogLevel::Info: {
            // One quota for every rate-limited Chronik log, as the Rust
            // bridge's log_print.
            static constinit BCLog::LogSiteLimit site_limit;
            LogInstance().LogPrintStr(std::string(msg),
                                      std::source_location::current(),
                                      BCLog::LogFlags::NONE,
                                      BCLog::Level::Info, &site_limit);
            return;
        }
    }
}

std::string AbcHost::FormatFullVersion() const {
    return ::FormatFullVersion();
}

void AbcHost::Sha256(std::span<const uint8_t> data, uint8_t out[32]) const {
    CSHA256().Write(data.data(), data.size()).Finalize(out);
}

} // namespace chronik::native::abc
