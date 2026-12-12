// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_BLOCK_H
#define BITCOIN_PRIMITIVES_BLOCK_H

#include <array>
#include <lotus_v2/header.h>
#include <lotus_v2/header_history.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/utxo_tree_store.h>
#include <memory>
#include <functional>
#include <optional>
#include <primitives/blockhash.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <span>
#include <stdexcept>
#include <uint256.h>
#include <util/time.h>

// A failure of this node's own block-state storage: the store cannot be
// read or written, or a state or tree node it must hold is missing or
// damaged. Never a property of a block or of a peer's data: a caller must
// not turn it into "invalid".
using V2StateCacheError = lotus::v2::UtxoTreeStoreError;

typedef std::array<uint8_t, 6> block_time_t;

/** Current thread's scoped construction domain, otherwise the startup-selected
 * process domain. A reference to a scoped value must not outlive that scope;
 * callers retaining the domain beyond their call must copy it. */
const lotus::v2::ChainId &GetActiveV2ChainId();
/** Select the process-wide domain during startup, before concurrent readers.
 * Runtime parameter construction must use ScopedV2ChainId, never this setter. */
void SetActiveV2ChainId(const lotus::v2::ChainId &chain_id);

/** Temporarily override only this thread's chain domain. Own the value rather
 * than borrowing caller storage; worker threads retain the selected process
 * domain unless they independently create an explicit scope. Scopes nest LIFO. */
class ScopedV2ChainId final {
public:
    explicit ScopedV2ChainId(const lotus::v2::ChainId &chain_id) noexcept;
    ~ScopedV2ChainId() noexcept;
    ScopedV2ChainId(const ScopedV2ChainId &) = delete;
    ScopedV2ChainId &operator=(const ScopedV2ChainId &) = delete;
    ScopedV2ChainId(ScopedV2ChainId &&) = delete;
    ScopedV2ChainId &operator=(ScopedV2ChainId &&) = delete;

private:
    const lotus::v2::ChainId m_chain_id;
    const lotus::v2::ChainId *const m_previous;
};

/**
 * Nodes collect new transactions into a block, hash them into a hash tree, and
 * scan through nonce values to make the block's hash satisfy proof-of-work
 * requirements. When they solve the proof-of-work, they broadcast the block to
 * everyone and the block is added to the block chain. The first transaction in
 * the block is a special one that creates a new coin owned by the creator of
 * the block.
 */
class CBlockHeader {
public:
    /** Hash of block this block is extending, or all zeros for genesis block */
    BlockHash hashPrevBlock;
    /** Target blockhash should meet encoded compactly */
    uint32_t nBits;
    /** Block time of the block encoded little endian (6 bytes) */
    block_time_t vTime;
    /** Nonce for miners to tweak the blockhash */
    uint64_t nNonce;
    /** Version of the header; lotus::v2::kHeaderVersion (2) for Lotus V2 */
    uint32_t nHeaderVersion;
    /** Size of the block in bytes */
    uint64_t nSize;
    /** Height of the block; length of the chain from genesis */
    uint64_t nHeight;
    /** Merkle root of the txs in the block (tx_root) */
    uint256 hashMerkleRoot;
    /** Sparse Merkle Tree state root after applying this block (state_root) */
    uint256 hashStateRoot;

    CBlockHeader() { SetNull(); }

    SERIALIZE_METHODS(CBlockHeader, obj) {
        READWRITE(obj.hashPrevBlock);
        READWRITE(obj.nBits);
        READWRITE(obj.vTime);
        READWRITE(obj.nNonce);
        READWRITE(obj.nHeaderVersion);
        READWRITE(obj.nSize);
        READWRITE(obj.nHeight);
        READWRITE(obj.hashMerkleRoot);
        READWRITE(obj.hashStateRoot);
    }

    void SetNull() {
        hashPrevBlock = BlockHash();
        nBits = 0;
        vTime.fill(0);
        nNonce = 0;
        nHeaderVersion = 0;
        nSize = 0;
        nHeight = 0;
        hashMerkleRoot.SetNull();
        hashStateRoot.SetNull();
    }

    bool IsNull() const { return (nBits == 0); }

    lotus::v2::Header ToV2Header() const;
    static CBlockHeader FromV2Header(const lotus::v2::Header &h);

    BlockHash GetHash() const;

    NodeSeconds Time() const {
        return NodeSeconds{std::chrono::seconds{GetBlockTime()}};
    }

    /**
     * Block time as advertised in the block header.
     * Might not correspond to actual mined or received time.
     */
    int64_t GetBlockTime() const {
        return uint64_t(vTime[0]) | (uint64_t(vTime[1]) << 8) |
               (uint64_t(vTime[2]) << 16) | (uint64_t(vTime[3]) << 24) |
               (uint64_t(vTime[4]) << 32) | (uint64_t(vTime[5]) << 40);
    }

    /** Set the block time as advertised in the block header. */
    void SetBlockTime(uint64_t nTime) {
        vTime = {{
            uint8_t((nTime & 0x0000000000ffULL)),
            uint8_t((nTime & 0x00000000ff00ULL) >> 8),
            uint8_t((nTime & 0x000000ff0000ULL) >> 16),
            uint8_t((nTime & 0x0000ff000000ULL) >> 24),
            uint8_t((nTime & 0x00ff00000000ULL) >> 32),
            uint8_t((nTime & 0xff0000000000ULL) >> 40),
        }};
    }

    /**
     * Block size, with full encoding, including header and txs.
     */
    uint64_t GetSize() const { return nSize; }

    /** Set the advertised block size in the block header. */
    void SetSize(uint64_t size) { nSize = size; }
};

class CBlock : public CBlockHeader {
public:
    // network and disk
    std::vector<CTransactionRef> vtx;

    // Memory-only flags for caching expensive checks
    // CheckBlock()
    mutable bool fChecked;
    // CheckMerkleRoot()
    mutable bool m_checked_merkle_root{false};

    CBlock() { SetNull(); }

    CBlock(const CBlockHeader &header) {
        SetNull();
        *(static_cast<CBlockHeader *>(this)) = header;
    }

    SERIALIZE_METHODS(CBlock, obj) {
        READWRITE(AsBase<CBlockHeader>(obj), obj.vtx);
    }

    void SetNull() {
        CBlockHeader::SetNull();
        vtx.clear();
        fChecked = false;
        m_checked_merkle_root = false;
    }

    CBlockHeader GetBlockHeader() const {
        CBlockHeader header;
        header.hashPrevBlock = hashPrevBlock;
        header.nBits = nBits;
        header.vTime = vTime;
        header.nNonce = nNonce;
        header.nHeaderVersion = nHeaderVersion;
        header.nSize = nSize;
        header.nHeight = nHeight;
        header.hashMerkleRoot = hashMerkleRoot;
        header.hashStateRoot = hashStateRoot;
        return header;
    }

    std::string ToString() const;
};

/**
 * Describes a place in the block chain to another node such that if the other
 * node doesn't have the same branch, it can find a recent common trunk.  The
 * further back it is, the further before the fork it may be.
 */
struct CBlockLocator {
    /**
     * Historically CBlockLocator's version field has been written to network
     * streams as the negotiated protocol version and to disk streams as the
     * client version, but the value has never been used.
     *
     * Hard-code to the highest protocol version ever written to a network
     * stream. SerParams can be used if the field requires any meaning in the
     * future,
     */
    static constexpr int DUMMY_VERSION = 70016;

    std::vector<BlockHash> vHave;

    CBlockLocator() = default;

    explicit CBlockLocator(std::vector<BlockHash> &&vHaveIn)
        : vHave(std::move(vHaveIn)) {}

    SERIALIZE_METHODS(CBlockLocator, obj) {
        int nVersion = DUMMY_VERSION;
        READWRITE(nVersion);
        READWRITE(obj.vHave);
    }

    void SetNull() { vHave.clear(); }

    bool IsNull() const { return vHave.empty(); }
};

namespace lotus::v2 {
struct Coin;
struct Outpoint;
struct SmtNode;
struct MonetaryState;
struct BlockUndoMessage;
class UtxoOverlayArena;
class MempoolOverlayLayer;
class MerklixOverlayManager;
} // namespace lotus::v2

struct V2TemplateBaseState {
    std::shared_ptr<const lotus::v2::SmtNode> utxo_root;
    // [Patch 035 optimization] Flat arena snapshot from MerklixOverlayManager
    // avoids exporting O(U) shared_ptr<SmtNode> trees on every mempool update.
    std::shared_ptr<const lotus::v2::UtxoOverlayArena> utxo_arena;
    lotus::v2::MonetaryState mon_state{};
    lotus::v2::HeaderHistoryFrontier history_frontier{};
    lotus::v2::MonetaryInteger sum_non_cb_effective_cost{0};
    size_t non_cb_tx_count{0};
    uint64_t height{0};
    uint64_t parent_mtp{0};
};

// The UTXO tree on disk.
//
// A chain state database has a store beside it that holds the UTXO tree of
// ONE block, the block it was last flushed at, and a small record of what
// recent blocks commit to. Connecting a block changes nothing on disk: the
// trees of the blocks connected since the last flush are in memory, as the
// nodes each block created on top of the stored tree. FlushBlockStates then
// writes the difference in one transaction.
//
// Every function here throws V2StateCacheError when a store fails.

// Opens the store in `dir`, creating it when there is none. Does nothing
// when it is already open.
void OpenBlockStateStore(const std::string &dir);
// Closes the store in `dir` and forgets the states that belong to it.
void CloseBlockStateStore(const std::string &dir);
// The records of what a block commits to are kept for this many blocks
// below the flushed block. Without its record the state of a block cannot
// be derived from its child's, so a reorganisation deeper than that needs a
// reindex.
constexpr uint64_t BLOCK_STATE_RETENTION = 2016;
struct BlockStateStoreInfo {
    bool open{false};
    // State records and tree nodes on disk.
    uint64_t states{0};
    uint64_t nodes{0};
    // The block whose tree is stored; null for a new store.
    BlockHash flushed_block{};
    uint64_t flushed_height{0};
    // Memory of the tree nodes created since the last flush.
    uint64_t unflushed_bytes{0};
};
BlockStateStoreInfo GetBlockStateStoreInfo(const std::string &dir);
struct BlockStateFlushResult {
    uint64_t nodes_written{0};
    uint64_t nodes_deleted{0};
    uint64_t bytes_written{0};
    uint64_t states_written{0};
};
// Makes the tree stored in `dir` the tree of the block `blockHash`, whose
// state must be in memory, and stores the records of the states derived
// since the last flush; drops the records of blocks below
// `prune_below_height`. Durable when it returns. Afterwards the block's
// tree is read from the store, and every other state that belonged to the
// store is forgotten: its tree may name nodes the flush deleted. A tree
// handed out before the flush can still be read until the store is flushed
// once more at another block.
BlockStateFlushResult FlushBlockStates(const std::string &dir,
                                       const BlockHash &blockHash,
                                       uint64_t nHeight,
                                       uint64_t prune_below_height);
// Derives the state of a block's parent from the block's own state, which
// must be in memory, by undoing the block: `created` are the coins the
// block added to the tree, `restored` the coins it removed from it (spent
// or expired), as they were. The parent's state is kept in memory like any
// other and belongs to the same store. Returns false, keeping nothing, when
// a coin to restore is still in the block's tree, or when the state does
// not give `committed_state_root`, the state root in the parent's header
// (null when the header commits to none).
bool RecordParentBlockState(
    const BlockHash &childHash, const BlockHash &parentHash,
    uint64_t parent_height, std::span<const lotus::v2::Outpoint> created,
    std::span<const lotus::v2::Coin> restored,
    const lotus::v2::MonetaryState &parent_mon_state,
    const lotus::v2::HeaderHistoryFrontier &parent_frontier,
    const lotus::v2::Hash *committed_state_root);
// Stores, durably, the records of the states derived since the last flush,
// and leaves the stored tree and the states in memory as they are. For a
// caller that is about to name such a block on disk.
void StoreBlockStateRecords(const std::string &dir);
// What a block commits to apart from its tree: from its state in memory,
// or from the record kept of it. False when neither is there.
bool GetRecordedBlockState(const BlockHash &blockHash,
                           lotus::v2::MonetaryState &mon_state_out,
                           lotus::v2::HeaderHistoryFrontier &frontier_out);
// Takes the state of a block, which must be in memory, out of its store:
// its whole tree is loaded into memory, so no flush can take nodes away
// from it or from states derived from it.
void DetachBlockState(const BlockHash &blockHash);
bool GetV2BlockStateSnapshot(
    const BlockHash &blockHash,
    std::shared_ptr<const lotus::v2::SmtNode> &utxo_root_out,
    lotus::v2::MonetaryState &mon_state_out);
uint256 ComputeV2BlockStateRoot(const CBlock &block,
                                const BlockHash &hashPrevBlock,
                                uint64_t nHeight,
                                uint64_t nParentMtp,
                                bool record = false);
void RecordV2BlockState(const CBlock &block,
                        const BlockHash &blockHash,
                        const BlockHash &hashPrevBlock,
                        uint64_t nHeight,
                        uint64_t nParentMtp);
// Only validation may enable its existing min-difficulty-network zero-root
// policy (currently testnet/regtest, unless -strictstateroot is enabled).
void RecordV2BlockState(const CBlock &block,
                        const BlockHash &blockHash,
                        const BlockHash &hashPrevBlock,
                        uint64_t nHeight,
                        uint64_t nParentMtp,
                        bool allow_uncommitted_state_root);
/**
 * Native atoms held by the unspent coins of a block's state: the sum of the
 * values of its non-token coins. The supply can pass 2^64 atoms, so the sum
 * is 128 bits wide. It is not part of any commitment and is not stored; it is
 * rebuilt from the coins.
 */
using V2Supply = unsigned __int128;
V2Supply GetV2BlockCirculatingSupply(const BlockHash &blockHash);
// Forgets every state held in memory, as a restart does. The genesis
// block's state and the trees on disk stay.
void ForgetBlockStatesForTest();
void SetV2BlockCirculatingSupplyForTest(const BlockHash &blockHash,
                                        V2Supply circulating_supply);
uint256 ComputeV2TxRootFromSubtreeA(const CTransaction &coinbase_tx,
                                    const lotus::v2::Hash &subtree_a_root);
uint256 ComputeV2StateRootFromOverlay(
    const CTransaction &coinbase_tx,
    const lotus::v2::MempoolOverlayLayer &overlay,
    uint32_t nBits,
    uint64_t nHeight,
    uint64_t nParentMtp,
    bool record = false,
    const BlockHash *pBlockHash = nullptr);
uint256 ComputeV2StateRootFromOverlay(
    const CTransaction &coinbase_tx,
    const lotus::v2::MempoolOverlayLayer &overlay,
    uint32_t nBits, uint64_t nHeight, uint64_t nParentMtp,
    bool record, const BlockHash *pBlockHash,
    const uint256 *declared_state_root);
bool AddTransactionToOverlay(lotus::v2::MempoolOverlayLayer &overlay,
                             const CTransactionRef &ptx,
                             int64_t fee_sats = 0,
                             int64_t sigchecks = 0);
bool AddTransactionToOverlay(lotus::v2::MerklixOverlayManager &manager,
                             const CTransactionRef &ptx,
                             int64_t fee_sats = 0,
                             int64_t sigchecks = 0);
size_t AddTransactionsToOverlayBatch(
    lotus::v2::MempoolOverlayLayer &overlay,
    std::span<const std::tuple<CTransactionRef, int64_t, int64_t>> txs);
size_t AddTransactionsToOverlayBatch(
    lotus::v2::MerklixOverlayManager &manager,
    std::span<const std::tuple<CTransactionRef, int64_t, int64_t>> txs);
bool RemoveTransactionFromOverlay(lotus::v2::MempoolOverlayLayer &overlay,
                                  const CTransaction &tx);
bool RemoveTransactionFromOverlay(lotus::v2::MerklixOverlayManager &manager,
                                  const CTransaction &tx);
V2TemplateBaseState BuildV2TemplateBaseState(
    std::span<const CTransactionRef> non_coinbase_txs,
    const BlockHash &hashPrevBlock,
    uint64_t nHeight,
    uint64_t nParentMtp);
/**
 * The frontier committed by the block at nHeight on top of hashPrevBlock, or
 * nothing if the parent's frontier isn't available.
 */
std::optional<lotus::v2::HeaderHistoryFrontier> GetV2NextBlockHistoryFrontier(
    const BlockHash &hashPrevBlock,
    uint64_t nHeight);
uint256 ComputeV2StateRootFromTemplate(
    const V2TemplateBaseState &base_state,
    const CTransaction &coinbase_tx,
    uint32_t nBits);
bool GetV2BlockStateCoinsAndMonetary(
    const BlockHash &blockHash,
    uint64_t nHeight,
    std::vector<lotus::v2::Coin> &coins_out,
    lotus::v2::MonetaryState &monetary_out);
// Records the state of a block from its whole coin set. The state is kept
// in memory, its whole tree with it, and belongs to no store until a store
// is flushed at this block.
void ImportV2BlockStateCoinsAndMonetary(
    const BlockHash &blockHash,
    const std::vector<lotus::v2::Coin> &coins,
    const lotus::v2::MonetaryState &monetary_state,
    const lotus::v2::HeaderHistoryFrontier &history_frontier,
    bool is_tip = true);
/**
 * The monetary state after `block`, from its parent's state and the linear
 * cost of each of its transactions in block order (V2TransactionLinearCost).
 */
lotus::v2::MonetaryState AdvanceV2BlockMonetaryState(
    const CBlock &block,
    const lotus::v2::MonetaryState &parent_mon_state,
    const std::vector<uint64_t> &tx_linear_costs);
/**
 * Cost of a block from the linear cost of each of its transactions in block
 * order. A launch profile charges nothing for the header or framing, so the
 * block's cost is the sum of its transactions' costs; the development profile
 * adds its stand-in envelope of 138 plus 64 per transaction. own is the cost
 * of the same block with its coinbase alone.
 */
struct V2BlockCost {
    lotus::v2::MonetaryInteger block;
    lotus::v2::MonetaryInteger own;
    uint64_t coinbase_bytes{0};
};
V2BlockCost ComputeV2BlockCost(const CBlock &block,
                               const std::vector<uint64_t> &tx_linear_costs);
/**
 * L(tx), a transaction's linear cost.
 *
 * On a launch profile this is the approved cost schedule: 2 cost units per
 * wire byte, the hashes, storage reads and state keys the transaction causes,
 * and the static charge of every script it runs. It depends on the outputs
 * the transaction spends, so `spent` has one entry per input: the spent
 * output for a spend, nothing for a coinbase or mint input. Nothing is
 * returned for a transaction that cannot be priced (a spent output is
 * missing, or a script is malformed or over the per-invocation cap); such a
 * transaction is invalid.
 *
 * The development profile keeps its stand-in, the serialized size plus 64 per
 * input and output, and ignores `spent`.
 */
std::optional<uint64_t>
V2TransactionLinearCost(const CTransaction &tx,
                        const lotus::v2::ResolvedCoins &spent);
/** The development profile's stand-in for L(tx). */
uint64_t V2StandInLinearCost(const CTransaction &tx);
/**
 * The launch schedule's pricing function, which needs the script VM. The
 * validation code registers it at start-up; a program that never validates
 * does not link it. V2TransactionLinearCost remembers each price by the
 * transaction's hash, which fixes the transaction and every output it spends.
 */
using V2TransactionCostFn = std::optional<uint64_t> (*)(
    const CTransaction &, const lotus::v2::ResolvedCoins &);
void SetV2TransactionCostFunction(V2TransactionCostFn fn);
/**
 * Looks up the output behind an outpoint, for callers that price transactions
 * against a UTXO tree.
 */
using V2OutputFinder =
    std::function<std::optional<lotus::v2::Output>(const lotus::v2::Outpoint &)>;
/** The outputs `tx` spends, found with `find`, for V2TransactionLinearCost. */
lotus::v2::ResolvedCoins V2ResolveSpentOutputs(const CTransaction &tx,
                                               const V2OutputFinder &find);
/** Per-block work of a compact target, as the monetary state records it. */
lotus::v2::MonetaryInteger V2WorkFromBits(uint32_t nBits);
/**
 * True when the active profile pays by the committed monetary state (tail
 * formula version 2). The development profile keeps the inherited schedule.
 */
bool V2IssuanceGovernsCoinbase();
/**
 * Monetary state committed by the block with this hash at this height; the
 * initial state for genesis. False when this node does not hold it.
 */
bool GetV2CommittedMonetaryState(const BlockHash &blockHash, uint64_t nHeight,
                                 lotus::v2::MonetaryState &monetary_out);
std::shared_ptr<const lotus::v2::SmtNode>
GetV2BlockUtxoRoot(const BlockHash &blockHash, bool *found_out = nullptr);
std::optional<CTxOut>
LookupV2SmtCoin(const std::shared_ptr<const lotus::v2::SmtNode> &root,
                const COutPoint &outpoint,
                uint32_t *height_out = nullptr,
                bool *coinbase_out = nullptr);

#endif // BITCOIN_PRIMITIVES_BLOCK_H

