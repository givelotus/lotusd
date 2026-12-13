// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hosts/abc/abc_v2.h>

#include <chronik/native/indexer_impl.h>
#include <ext/lotus_v2/db/model.h>
#include <ext/lotus_v2/groups/groups.h>
#include <ext/lotus_v2/http/v2_http.h>
#include <ext/lotus_v2/service/service.h>

#include <blockindex.h>
#include <chainparams.h>
#include <config.h>
#include <lotus_v2/chronik_explorer.h>
#include <lotus_v2/chronik_legacy.h>
#include <lotus_v2/header.h>
#include <lotus_v2/output.h>
#include <lotus_v2/tagged_hash.h>
#include <lotus_v2/transaction.h>
#include <node/blockstorage.h>
#include <node/context.h>
#include <node/kernel_notifications.h>
#include <node/snapshot.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <validation.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>

namespace chronik::native::abc {

namespace ffi = lotus_v2::ffi;

namespace {

ffi::Bytes32 HashArray(const uint256 &hash) {
    ffi::Bytes32 out;
    std::copy_n(hash.begin(), 32, out.begin());
    return out;
}

ffi::WireRange Range(const lotus::v2::ChronikWireRange &r) {
    return ffi::WireRange{.offset = r.offset, .length = r.length};
}

/** Where a block's bytes are in the node's block files. */
FlatFilePos BlockPos(const CBlockIndex &bindex) {
    LOCK(::cs_main);
    return FlatFilePos(bindex.nFile, bindex.nDataPos);
}

} // namespace

ffi::Binding GetV2Binding() {
    const ffi::Bytes32 genesis = HashArray(Params().GenesisBlock().GetHash());
    return ffi::Binding{
        .chain_id = GetActiveV2ChainId(),
        .genesis = genesis,
        .profile =
            lotus::v2::TaggedHash(lotus::v2::HashDomain::HeaderBody, genesis),
    };
}

ffi::NativeTx ConvertV2NativeTx(const CTransaction &ctx, bool coinbase,
                                uint32_t n, uint32_t file_num,
                                uint64_t data_pos,
                                std::span<const uint8_t> wire) {
    const auto fail = [&](const std::string &what) {
        return std::runtime_error("Chronik cannot index transaction " +
                                  ctx.GetId().GetHex() + ": " + what);
    };
    std::vector<uint8_t> fact_wire;
    std::vector<lotus::v2::ChronikFullInput> fact_inputs;
    std::vector<std::vector<uint8_t>> output_wires;
    uint64_t lock = ctx.nLockTime;
    if (ctx.nVersion < 7) {
        auto facts = lotus::v2::MakeChronikLegacyFacts(ctx, coinbase);
        if (!std::equal(facts.wire.begin(), facts.wire.end(), wire.begin(),
                        wire.end())) {
            throw fail("its bytes are not the block's");
        }
        fact_wire = std::move(facts.wire);
        fact_inputs = std::move(facts.inputs);
        output_wires = std::move(facts.outputs);
    } else {
        // The transaction as it is in its block: its own bytes, read by the
        // node's parser. Nothing is converted, defaulted or re-encoded.
        const std::vector<uint8_t> frame(wire.begin(), wire.end());
        lotus::v2::Transaction v2tx;
        std::string err;
        if (!lotus::v2::DecodeTransaction(frame, lotus::v2::DefaultTxProfile,
                                          v2tx, err)) {
            throw fail("it does not parse: " + err);
        }
        lotus::v2::Hash32 txid{}, txhash{};
        if (!lotus::v2::ComputeTransactionIdentities(
                v2tx, lotus::v2::DefaultTxProfile, GetActiveV2ChainId(), txid,
                txhash, err)) {
            throw fail("no identity: " + err);
        }
        if (txid != HashArray(ctx.GetId()) ||
            txhash != HashArray(ctx.GetHash())) {
            throw fail("its bytes have another identity");
        }
        if (!lotus::v2::MakeChronikExplorerFacts(
                v2tx, lotus::v2::DefaultTxProfile, wire, fact_wire,
                fact_inputs, err)) {
            throw fail(err);
        }
        lock = v2tx.lock;
        // The outputs are the frame's tail: slice each one from the bytes.
        size_t tail = 0;
        std::vector<size_t> sizes;
        for (const auto &out : v2tx.outputs) {
            size_t size = 0;
            if (!lotus::v2::ComputeOutputSerializedSize(out, size, err)) {
                throw fail("output size: " + err);
            }
            sizes.push_back(size);
            tail += size;
        }
        if (tail > wire.size()) {
            throw fail("output bounds");
        }
        size_t at = wire.size() - tail;
        for (const size_t size : sizes) {
            output_wires.emplace_back(wire.begin() + at,
                                      wire.begin() + at + size);
            at += size;
        }
    }

    ffi::NativeTx tx;
    tx.txid = HashArray(ctx.GetId());
    tx.txhash = HashArray(ctx.GetHash());
    tx.index = n;
    tx.file_num = file_num;
    tx.data_pos = data_pos;
    tx.full_inputs.reserve(fact_inputs.size());
    for (size_t i = 0; i < fact_inputs.size(); ++i) {
        const auto &fi = fact_inputs[i];
        if (fi.flags == 1 || fi.flags == 4 || fi.flags == 6) {
            tx.inputs.push_back(ffi::Input{
                .txid = fi.prev_txid,
                .out_idx = fi.prev_index,
                .input_index = static_cast<uint32_t>(i),
            });
        }
        ffi::NativeFullInput full;
        full.prev_txid = fi.prev_txid;
        full.prev_index = fi.prev_index;
        full.sequence = fi.sequence;
        full.flags = fi.flags;
        full.path_index = fi.path_index;
        full.has_coinbase_data = fi.has_coinbase_data;
        full.coinbase_data = Range(fi.coinbase_data);
        full.witnesses.reserve(fi.witnesses.size());
        for (const auto &w : fi.witnesses) {
            full.witnesses.push_back(ffi::NativeWitness{
                .script = Range(w.script),
                .siblings_table = Range(w.siblings_table),
                .siblings_count = w.siblings_count,
                .arguments_table = Range(w.arguments_table),
                .arguments_count = w.arguments_count,
            });
        }
        tx.full_inputs.push_back(std::move(full));
    }
    tx.outputs.reserve(output_wires.size());
    for (auto &wire : output_wires) {
        tx.outputs.push_back(ffi::NativeOutput{.wire = std::move(wire)});
    }
    tx.wire = std::move(fact_wire);
    tx.lock = lock;
    return tx;
}

ffi::NativeBlock ConvertV2NativeBlock(const CBlock &block,
                                      const CBlockIndex &bindex,
                                      std::span<const uint8_t> raw_block) {
    if (bindex.nHeight < 0) {
        throw std::runtime_error("Block height cannot be negative");
    }
    const uint64_t height = static_cast<uint64_t>(bindex.nHeight);
    ffi::NativeBlock out;
    out.anchor = ffi::Anchor{.block_id = HashArray(bindex.GetBlockHash()),
                             .height = height};
    out.parent =
        height == 0
            ? out.anchor
            : ffi::Anchor{.block_id = HashArray(bindex.pprev
                                                    ? bindex.pprev->GetBlockHash()
                                                    : ::BlockHash()),
                          .height = height - 1};

    // The block's own bytes: its header first, then its transactions.
    if (raw_block.size() < lotus::v2::HEADER_SIZE + BLOCK_TX_COUNT_SIZE) {
        throw std::runtime_error("Chronik cannot index block " +
                                 bindex.GetBlockHash().GetHex() +
                                 ": its bytes are shorter than a header");
    }
    static_assert(lotus::v2::HEADER_SIZE == std::tuple_size_v<
                                                decltype(out.header_wire)>);
    std::copy_n(raw_block.begin(), lotus::v2::HEADER_SIZE,
                out.header_wire.begin());

    uint32_t file_num = 0;
    uint64_t block_data_pos = 0;
    {
        LOCK(::cs_main);
        file_num = uint32_t(bindex.nFile);
        block_data_pos = bindex.nDataPos;
    }
    // Same offsets as the core Chronik index: the header and the u32
    // transaction count precede the first transaction's frame.
    uint64_t data_pos = block_data_pos + ::GetSerializeSize(CBlockHeader()) +
                        BLOCK_TX_COUNT_SIZE;
    out.transactions.reserve(block.vtx.size());
    for (size_t n = 0; n < block.vtx.size(); ++n) {
        const CTransaction &ctx = *block.vtx[n];
        const size_t tx_size = ::GetSerializeSize(ctx);
        data_pos += GetSizeOfCompactSize(tx_size);
        const uint64_t at = data_pos - block_data_pos;
        if (at > raw_block.size() || tx_size > raw_block.size() - at) {
            throw std::runtime_error("Chronik cannot index transaction " +
                                     ctx.GetId().GetHex() +
                                     ": it lies outside its block's bytes");
        }
        out.transactions.push_back(ConvertV2NativeTx(
            ctx, height == 0 || n == 0, uint32_t(n), file_num, data_pos,
            raw_block.subspan(at, tx_size)));
        data_pos += tx_size;
    }
    return out;
}

// ---- AbcV2ServiceExtension ----

namespace {

/**
 * The largest block the index takes. The consensus block size limit moves
 * with the chain (BlockManager::NextBlockSizeLimit) and the node has
 * already applied it to every block it hands over, so the index does not
 * keep a limit of its own: this is the bound of its 64-bit arithmetic,
 * the same for every node and far above any block a machine can hold.
 */
uint64_t V2MaxBlockBytes() {
    return lotus_v2::Bounds::MAX_BLOCK_BYTES;
}

/** bridge.rs v2_limits: index bounds follow the block-size limit. */
ffi::ServiceLimits V2Limits() {
    const uint64_t block_bytes = V2MaxBlockBytes();
    const lotus_v2::Bounds bounds(block_bytes);
    return ffi::ServiceLimits{
        .block_bytes = block_bytes,
        .transactions = bounds.Transactions(),
        .changes = bounds.Changes(),
        .roots = 256,
        .clauses = lotus::v2::MAX_OUTPUT_BRANCHES,
        .page_size = 1000,
        .posting_reads = 65536,
        .work = 131072,
        .response_bytes = 1024 * 1024,
    };
}

/**
 * Reads indexed transactions from the node's block files and converts
 * them exactly as at connect (the index stores only positions).
 */
class AbcTxSource final : public lotus_v2::TxSource {
public:
    explicit AbcTxSource(const node::NodeContext &node) : m_node(node) {}
    lotus_v2::NodeTx LoadTx(const lotus_v2::TxPos &pos,
                            const lotus_v2::TxId &txid,
                            bool coinbase) const override {
        CMutableTransaction mtx;
        if (!m_node.chainman->m_blockman.ReadTxFromDisk(
                mtx, FlatFilePos(int(pos.file_num), pos.data_pos))) {
            throw std::runtime_error("Reading tx data from disk failed");
        }
        const CTransaction tx(std::move(mtx));
        if (HashArray(tx.GetId()) != txid.hash.b) {
            throw std::runtime_error(
                "transaction identity at block-file position");
        }
        // The transaction's own bytes, as they are in the block file.
        std::vector<uint8_t> wire(::GetSerializeSize(tx));
        {
            AutoFile file{m_node.chainman->m_blockman.OpenBlockFile(
                FlatFilePos(int(pos.file_num), pos.data_pos), true)};
            if (file.IsNull()) {
                throw std::runtime_error("Reading tx data from disk failed");
            }
            file.read(MakeWritableByteSpan(wire));
        }
        return lotus_v2::NodeTx::From(lotus_v2::ConvertNativeTx(
            ConvertV2NativeTx(tx, coinbase, 0, pos.file_num, pos.data_pos,
                              wire),
            lotus_v2::Anchor{}));
    }

private:
    const node::NodeContext &m_node;
};

} // namespace

AbcV2ServiceExtension::AbcV2ServiceExtension(const node::NodeContext &node,
                                             const Host &host)
    : m_node(node), m_host(host) {}

AbcV2ServiceExtension::~AbcV2ServiceExtension() = default;

void AbcV2ServiceExtension::Log(const std::string &msg) const {
    m_host.Log(LogLevel::Debug, msg);
}

void AbcV2ServiceExtension::Open(const std::filesystem::path &indexes_dir,
                                 bool wipe) {
    // Rust: <datadir_net>/indexes/chronik/v2_index, whatever the legacy
    // env's backend.
    const std::filesystem::path path = indexes_dir / "chronik" / "branch_index";
    // An env is opened once per process: release any previous service first.
    SetService(nullptr);
    if (wipe) {
        std::filesystem::remove_all(path);
    }
    const auto dir_type = std::filesystem::symlink_status(path).type();
    const bool has_directory = dir_type == std::filesystem::file_type::directory;
    if (!has_directory && dir_type != std::filesystem::file_type::not_found) {
        throw ChronikError("Invalid branch index directory: " + path.string());
    }
    const auto data_type =
        std::filesystem::symlink_status(path / "mdbx.dat").type();
    const bool fresh = data_type == std::filesystem::file_type::not_found;
    if (!fresh && data_type != std::filesystem::file_type::regular) {
        throw ChronikError("Invalid branch index file: " + path.string());
    }
    if (fresh && has_directory) {
        // An interruption may leave an empty directory or only MDBX's lock
        // file before it creates the database. Leave any other state visible.
        for (const auto &entry : std::filesystem::directory_iterator(path)) {
            if (entry.path().filename() != "mdbx.lck" ||
                !std::filesystem::is_regular_file(entry.symlink_status())) {
                throw ChronikError("branch index data is missing: " + path.string());
            }
            std::filesystem::remove(entry.path());
        }
        std::filesystem::remove(path);
    }
    std::filesystem::create_directories(path.parent_path());
    const ffi::Binding binding = GetV2Binding();
    auto sha256 = [this](ByteView data, uint8_t out[32]) {
        m_host.Sha256(data, out);
    };
    // Report open, identity and schema errors without replacing an existing index.
    const auto source = std::make_shared<AbcTxSource>(m_node);
    try {
        SetService(lotus_v2::V2Service::Open(path.string(), binding, fresh,
                                             V2Limits(), sha256, source));
    } catch (const std::exception &e) {
        throw ChronikError(std::string("Branch index service open failed: ") + e.what());
    }
}

void AbcV2ServiceExtension::Resync() {
    lotus_v2::V2Service &v2 = *m_service;
    ChainstateManager &chainman = *m_node.chainman;
    const CBlockIndex *tip =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
    if (!tip || tip->nHeight < 0) {
        return;
    }
    const auto active_at = [&](uint64_t height) -> const CBlockIndex * {
        LOCK(chainman.GetMutex());
        if (height > uint64_t(std::numeric_limits<int>::max())) {
            return nullptr;
        }
        return chainman.ActiveChain()[int(height)];
    };
    while (const std::optional<ffi::Anchor> cp = v2.Checkpoint()) {
        if (m_host.ShutdownRequested()) {
            return;
        }
        if (cp->height <= uint64_t(tip->nHeight)) {
            const CBlockIndex *bindex = active_at(cp->height);
            if (bindex && HashArray(bindex->GetBlockHash()) == cp->block_id) {
                break;
            }
        }
        v2.DisconnectBlock(*cp);
    }

    const auto checkpoint = v2.Checkpoint();
    const int64_t start_height = checkpoint ? int64_t(checkpoint->height) + 1 : 0;
    for (int64_t h = start_height; h <= tip->nHeight; ++h) {
        if (m_host.ShutdownRequested()) {
            return;
        }
        const CBlockIndex *bindex = active_at(uint64_t(h));
        CBlock block;
        std::vector<uint8_t> raw;
        if (!bindex || !chainman.m_blockman.ReadBlock(block, *bindex) ||
            !chainman.m_blockman.ReadRawBlock(raw, BlockPos(*bindex))) {
            throw ChronikError(strprintf("Cannot read resync block at height %d", h));
        }
        ffi::NativeBlock native = ConvertV2NativeBlock(block, *bindex, raw);
        if (h == 0) {
            v2.InitializeGenesis(native);
        } else {
            v2.ConnectBlock(native);
        }
    }

    const auto indexed = v2.Checkpoint();
    if (!indexed || indexed->height != uint64_t(tip->nHeight) ||
        indexed->block_id != HashArray(tip->GetBlockHash())) {
        throw ChronikError("resync did not reach the node's active tip");
    }
    v2.PublishAuthority(*indexed);
}

void AbcV2ServiceExtension::Connect(const Block &block, WriteTxn *) {
    const CBlockIndex *bindex = WITH_LOCK(
        m_node.chainman->GetMutex(),
        return m_node.chainman->m_blockman.LookupBlockIndex(
            ::BlockHash(uint256(std::span<const uint8_t>(block.info.hash.b)))));
    if (!bindex) {
        return;
    }
    CBlock cblock;
    std::vector<uint8_t> raw;
    if (!m_node.chainman->m_blockman.ReadBlock(cblock, *bindex) ||
        !m_node.chainman->m_blockman.ReadRawBlock(raw, BlockPos(*bindex))) {
        m_host.Log(LogLevel::InfoNoRateLimit,
                   "Chronik branch index did not index block " +
                       bindex->GetBlockHash().GetHex() +
                       ": cannot read it\n");
        return;
    }
    ffi::NativeBlock native;
    try {
        native = ConvertV2NativeBlock(cblock, *bindex, raw);
    } catch (const V2StateCacheError &failure) {
        StopOnTreeStore(failure);
        return;
    } catch (const std::exception &e) {
        m_host.Log(LogLevel::InfoNoRateLimit,
                   std::string("Chronik branch index did not index a block: ") +
                       e.what() + "\n");
        return;
    }
    try {
        if (native.anchor.height == 0) {
            m_service->InitializeGenesis(native);
        } else {
            m_service->ConnectBlock(native);
        }
        try {
            m_service->PublishAuthority(native.anchor);
        } catch (const std::exception &) {
        }
    } catch (const V2StateCacheError &failure) {
        StopOnTreeStore(failure);
    } catch (const std::exception &e) {
        Log(std::string("Chronik connect_block skipped: ") + e.what() +
            "\n");
    }
}

void AbcV2ServiceExtension::Disconnect(const Block &block, WriteTxn *) {
    if (block.info.height < 0) {
        return;
    }
    const ffi::Anchor expected{.block_id = block.info.hash.b,
                               .height = uint64_t(block.info.height)};
    try {
        m_service->DisconnectBlock(expected);
        if (const auto cp = m_service->Checkpoint()) {
            m_service->PublishAuthority(*cp);
        }
    } catch (const std::exception &) {
    }
}

void AbcV2ServiceExtension::Close() { SetService(nullptr); }

void AbcV2ServiceExtension::StopOnTreeStore(
    const V2StateCacheError &failure) const {
    if (m_node.notifications) {
        StopOnTreeStoreFailure(*m_node.notifications, failure);
    }
}

std::shared_ptr<lotus_v2::V2Service> AbcV2ServiceExtension::Service() const {
    std::lock_guard<std::mutex> lock(m_service_mutex);
    return m_service;
}

void AbcV2ServiceExtension::SetService(
    std::shared_ptr<lotus_v2::V2Service> service) {
    std::lock_guard<std::mutex> lock(m_service_mutex);
    m_service = std::move(service);
}

/**
 * The node's Avalanche finality boundary, read from the published chain
 * snapshot without a lock. Empty for a node that does not run Avalanche.
 */
static std::function<std::optional<lotus_v2::http::ChainFinality>()>
ChainFinalitySource(const node::NodeContext &node) {
    if (!node.avalanche || !node.snapshot_publisher) {
        return nullptr;
    }
    return [publisher = node.snapshot_publisher,
            chainman = node.chainman.get()]()
               -> std::optional<lotus_v2::http::ChainFinality> {
        const auto snapshot = publisher->Load();
        if (!snapshot || !snapshot->chain_valid ||
            snapshot->chainman_ptr != chainman || snapshot->height < 0) {
            return std::nullopt;
        }
        return lotus_v2::http::ChainFinality{
            .tip = {HashArray(snapshot->best_block_hash),
                    uint64_t(snapshot->height)},
            .finalized_height = snapshot->avalanche_finalized_height,
        };
    };
}

/**
 * Chronik's mempool and the branch group indexing it, read under the
 * indexer's lock; empty without an indexer or the groups extension.
 */
static decltype(lotus_v2::http::NodeSources::mempool)
MempoolSource(const IndexerImpl *indexer) {
    if (!indexer) {
        return nullptr;
    }
    const GroupDef *branch = nullptr;
    for (const auto &ext : indexer->Extensions()) {
        if (const auto *groups =
                dynamic_cast<const lotus_v2::LegacyGroupsExtension *>(
                    ext.get())) {
            branch = &groups->BranchGroup();
        }
    }
    if (!branch) {
        return nullptr;
    }
    return [indexer, branch](const auto &read) {
        try {
            const IndexerSnapshot snap = indexer->Snapshot();
            read(snap.Mempool(), *branch);
            return true;
        } catch (const std::exception &) {
            return false;
        }
    };
}

void AbcV2ServiceExtension::RegisterRoutes(Router &router,
                                           const IndexerImpl *indexer) {
    // Each request takes the current service: while it is closed every route
    // answers index_unavailable.
    lotus_v2::http::RegisterV2Routes(
        router,
        [this, mempool = MempoolSource(indexer)]()
            -> std::optional<lotus_v2::http::V2HttpState> {
            std::shared_ptr<lotus_v2::V2Service> service = Service();
            if (!service) {
                return std::nullopt;
            }
            return lotus_v2::http::MakeV2HttpState(
                *service,
                [this](ByteView data, uint8_t out[32]) {
                    m_host.Sha256(data, out);
                },
                lotus_v2::http::NodeSources{
                    .fee_rate =
                        [this]()
                            -> std::optional<lotus_v2::http::RelayFeeRate> {
                        const std::optional<IndexedFeeRate> rate =
                            m_host.GetIndexedFeeRate();
                        if (!rate) {
                            return std::nullopt;
                        }
                        return lotus_v2::http::RelayFeeRate{
                            rate->atoms_per_kcu, rate->height,
                            rate->floor_atoms_per_kcu, rate->dust_limit_atoms,
                            rate->rent_atoms_per_block_q32, rate->block_id};
                    },
                    .block_size_limit =
                        [this]()
                            -> std::optional<lotus_v2::http::BlockSizeLimit> {
                        const std::optional<NextBlockSizeLimit> limit =
                            m_host.GetNextBlockSizeLimit();
                        if (!limit) {
                            return std::nullopt;
                        }
                        return lotus_v2::http::BlockSizeLimit{
                            limit->limit, limit->median, limit->window,
                            limit->height};
                    },
                    .coin_lifespan =
                        [this]()
                            -> std::optional<lotus_v2::http::CoinLifespan> {
                        const std::optional<CoinLifespan> life =
                            m_host.GetCoinLifespan();
                        if (!life) {
                            return std::nullopt;
                        }
                        return lotus_v2::http::CoinLifespan{
                            life->height, life->target_block_interval_seconds,
                            life->min_blocks, life->max_blocks};
                    },
                    .coin_expiry_heights =
                        [this](const std::vector<lotus_v2::OutPoint> &ops) {
                            std::vector<OutPoint> outpoints;
                            outpoints.reserve(ops.size());
                            for (const lotus_v2::OutPoint &op : ops) {
                                outpoints.push_back(
                                    OutPoint{Hash32{op.txid.hash.b},
                                             op.out_idx});
                            }
                            return m_host.CoinExpiryHeights(outpoints);
                        },
                    .chain_finality = ChainFinalitySource(m_node),
                    .mempool = mempool,
                    .frozen =
                        [this](const std::vector<lotus_v2::TxId> &txids) {
                            std::vector<TxId> ids;
                            ids.reserve(txids.size());
                            for (const lotus_v2::TxId &txid : txids) {
                                ids.push_back(txid.hash);
                            }
                            return m_host.AreFrozen(ids);
                        },
                });
        });
}

} // namespace chronik::native::abc
