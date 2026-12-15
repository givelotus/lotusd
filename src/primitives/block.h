// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_BLOCK_H
#define BITCOIN_PRIMITIVES_BLOCK_H

#include <array>
#include <consensus/consensus.h>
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
#include <limits>
#include <stdexcept>
#include <streams.h>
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

/**
 * The most transactions a block may hold: 33,554,432 (2^25). A block that
 * counts more cannot be decoded, so it is invalid on every node. The bound
 * is the block's own and does not follow MAX_SIZE, the general bound on
 * decoded lengths. The capacity target, 100,000 transactions a second, is
 * 12,000,000 transactions in a 120-second block.
 */
static constexpr uint64_t MAX_BLOCK_TRANSACTIONS{33'554'432};

/**
 * Decode one transaction that must fill frame exactly.
 * Throws std::ios_base::failure otherwise.
 */
CTransactionRef UnserializeFramedTransaction(Span<const uint8_t> frame);

/** The bytes a framed transaction of tx_size bytes takes in a block. */
inline uint64_t BlockFramedTxSize(uint64_t tx_size) {
    return GetSizeOfCompactSize(tx_size) + tx_size;
}

/** The size of a block's u32 transaction count. */
static constexpr uint64_t BLOCK_TX_COUNT_SIZE = 4;

/**
 * A block's transactions on the wire and on disk: their count as a u32, at
 * most MAX_BLOCK_TRANSACTIONS, then each transaction as its shortest
 * CompactSize byte length followed by its bytes. Each transaction must fill
 * its frame exactly. This is the one writer and the one reader.
 */
struct BlockTransactionsFormatter {
    template <typename Stream>
    void Ser(Stream &s, const std::vector<CTransactionRef> &vtx) {
        if (vtx.size() > MAX_BLOCK_TRANSACTIONS) {
            throw std::ios_base::failure(
                "block has more than MAX_BLOCK_TRANSACTIONS transactions");
        }
        ser_writedata32(s, static_cast<uint32_t>(vtx.size()));
        for (const CTransactionRef &tx : vtx) {
            WriteCompactSize(s, tx->GetTotalSize());
            s << *tx;
        }
    }

    template <typename Stream>
    void Unser(Stream &s, std::vector<CTransactionRef> &vtx) {
        vtx.clear();
        const uint32_t count{ser_readdata32(s)};
        if (count > MAX_BLOCK_TRANSACTIONS) {
            throw std::ios_base::failure(
                "block has more than MAX_BLOCK_TRANSACTIONS transactions");
        }
        // Every frame takes at least one byte, but a count the stream does
        // not back must not reserve memory for all of it.
        vtx.reserve(std::min<uint32_t>(count, 1 << 16));
        std::vector<uint8_t> frame;
        for (uint32_t i = 0; i < count; ++i) {
            // The frame length is held to the transaction size rule itself,
            // not to the general bound on decoded lengths.
            const uint64_t len = ReadCompactSize(s, /*range_check=*/false);
            if (len > MAX_TX_SIZE) {
                throw std::ios_base::failure(
                    "block transaction larger than MAX_TX_SIZE");
            }
            if constexpr (ContiguousReadStream<Stream>) {
                if (len > s.size()) {
                    throw std::ios_base::failure("block transaction frame");
                }
                vtx.push_back(UnserializeFramedTransaction(
                    {UCharCast(s.data()), size_t(len)}));
                s.ignore(len);
            } else {
                frame.resize(len);
                s.read(MakeWritableByteSpan(frame));
                vtx.push_back(UnserializeFramedTransaction(frame));
            }
        }
    }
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
        READWRITE(AsBase<CBlockHeader>(obj),
                  Using<BlockTransactionsFormatter>(obj.vtx));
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
class MempoolOverlayLayer;
class MerklixOverlayManager;
} // namespace lotus::v2

/**
 * A block's state transition with every transaction but the coinbase applied.
 *
 * A block's coinbase coins enter the UTXO tree one block late (C17): the tree
 * of block h is the tree of block h-1, plus the coins of block h-1's
 * coinbase, plus what block h's other transactions create, less what they
 * spend. Block h's own coinbase coins enter with block h+1. So this is the
 * whole of the block's tree, and the state root it gives
 * (ComputeV2StateRootFromTemplate) holds for every coinbase a miner may
 * choose. Block validation builds the same state with the same code and
 * then only notes the block's coinbase coins for the block's child.
 */
struct V2TemplateBaseState {
    //! The block's UTXO tree: the parent's tree with the parent's coinbase
    //! coins and the non-coinbase transactions applied.
    std::shared_ptr<const lotus::v2::SmtNode> utxo_root;
    //! The parent's monetary state.
    lotus::v2::MonetaryState mon_state{};
    //! The frontier the block commits; meaningless if the parent's is missing.
    lotus::v2::HeaderHistoryFrontier history_frontier{};
    bool parent_history_frontier_missing{false};
    //! Effective cost of the non-coinbase transactions, with no envelope.
    lotus::v2::MonetaryInteger non_cb_cost{0};
    size_t non_cb_tx_count{0};
    //! The parent's coins these transactions spend, and the coins they create
    //! and leave unspent.
    std::vector<lotus::v2::Outpoint> erased_outpoints;
    std::vector<lotus::v2::Coin> inserted_coins;
    BlockHash parent_hash{};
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
    // The schema of an older store that opening replaced with an empty one.
    std::optional<uint32_t> replaced_schema;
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
// block's transactions added to the tree (none of them the coinbase's, which
// are not in the block's tree), `restored` the coins it removed from it
// (spent or expired), as they were, and `parent_pending` the coins of the
// parent's coinbase, which entered the tree with the block and leave it
// again: they must be in the block's tree as given, and they are kept with
// the parent's state. The parent's state is kept in memory like any
// other and belongs to the same store. Returns false, keeping nothing, when
// a coin to restore is still in the block's tree, or when the state does
// not give `committed_state_root`, the state root in the parent's header
// (null when the header commits to none). `parent_bits` are the parent's own
// difficulty bits.
bool RecordParentBlockState(
    const BlockHash &childHash, const BlockHash &parentHash,
    uint64_t parent_height, std::span<const lotus::v2::Outpoint> created,
    std::span<const lotus::v2::Coin> restored,
    std::span<const lotus::v2::Coin> parent_pending,
    const lotus::v2::MonetaryState &parent_mon_state,
    const lotus::v2::HeaderHistoryFrontier &parent_frontier,
    uint32_t parent_bits, const lotus::v2::Hash *committed_state_root);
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
// The tree a block commits to in its state root, and its monetary state.
// The tree does not hold the block's own coinbase coins.
bool GetV2BlockStateSnapshot(
    const BlockHash &blockHash,
    std::shared_ptr<const lotus::v2::SmtNode> &utxo_root_out,
    lotus::v2::MonetaryState &mon_state_out);
/**
 * The tree the child of a block starts from: the block's tree with the coins
 * of the block's coinbase inserted. This is the one place a coinbase coin
 * enters a tree. It holds every coin that exists after the block, so it is
 * also the tree to look a coin up in at the tip. False when this node does
 * not hold the block's tree.
 */
bool GetV2ChildBaseState(
    const BlockHash &parentHash,
    std::shared_ptr<const lotus::v2::SmtNode> &utxo_root_out,
    lotus::v2::MonetaryState &mon_state_out);
/**
 * The coins of a block's own coinbase, which its child inserts: from its
 * state in memory or the record kept of it. A null hash and the genesis
 * block have none. False when this node holds neither.
 */
bool GetV2BlockPendingCoinbase(const BlockHash &blockHash,
                               std::vector<lotus::v2::Coin> &pending_out);
/** The root of the tree a block commits to, from its state or its record. */
bool GetRecordedBlockUtxoRoot(const BlockHash &blockHash,
                              lotus::v2::Hash &utxo_root_out);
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
// policy (regtest only, unless -strictstateroot is enabled).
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
    uint64_t nHeight,
    uint64_t nParentMtp);
/**
 * The state root of a block of these bits built on this base. It does not
 * depend on the block's coinbase: neither the tree nor the monetary state
 * holds anything of it.
 */
uint256 ComputeV2StateRootFromTemplate(
    const V2TemplateBaseState &base_state, uint32_t nBits);
/**
 * The same first step, read from the mempool's overlay, which has applied
 * each of its transactions as it arrived. The overlay applies a transaction
 * with the code BuildV2TemplateBaseState applies it with, so for the same
 * transactions the two return the same state; the overlay has merely done
 * the work already.
 */
V2TemplateBaseState
V2TemplateBaseStateOfOverlay(const lotus::v2::MempoolOverlayLayer &overlay);
uint256 ComputeV2StateRootFromOverlay(
    const lotus::v2::MempoolOverlayLayer &overlay, uint32_t nBits);

/**
 * A block's state, built once: its root is checked against the header and,
 * if the block is valid, the same state is committed. StateRoot() is null if
 * the parent's header history is unavailable.
 */
class V2PreparedBlockState {
public:
    V2PreparedBlockState() = default;
    V2PreparedBlockState(std::shared_ptr<void> state, const uint256 &root)
        : m_state(std::move(state)), m_root(root) {}
    explicit operator bool() const { return m_state != nullptr; }
    const uint256 &StateRoot() const { return m_root; }
    //! Publish the state as that of blockHash. Throws V2StateCacheError.
    void Commit(const BlockHash &blockHash);

private:
    std::shared_ptr<void> m_state;
    uint256 m_root;
};
V2PreparedBlockState PrepareV2BlockState(const CBlock &block,
                                         const BlockHash &hashPrevBlock,
                                         uint64_t nHeight,
                                         uint64_t nParentMtp);
V2PreparedBlockState PrepareV2BlockState(V2TemplateBaseState base,
                                         const CTransaction &coinbase_tx,
                                         uint32_t nBits);
bool GetV2BlockStateCoinsAndMonetary(
    const BlockHash &blockHash,
    uint64_t nHeight,
    std::vector<lotus::v2::Coin> &coins_out,
    lotus::v2::MonetaryState &monetary_out);
/**
 * Calls `read` with the tree and the monetary state of a block's state,
 * found as GetV2BlockStateCoinsAndMonetary finds them (the tree is empty
 * at height 0), without copying a coin out. False, without calling `read`,
 * when the state is not there. `read` runs under the lock that block
 * states are changed and flushed under, so no node it reads is let go
 * meanwhile; it should read no more of the tree than it needs.
 */
bool ReadBlockStateTree(
    const BlockHash &blockHash, uint64_t nHeight,
    const std::function<void(const std::shared_ptr<const lotus::v2::SmtNode> &,
                             const lotus::v2::MonetaryState &)> &read);
// Records the state of a block from the coins of its tree and the coins of
// its own coinbase (`pending_coinbase`), which its tree does not hold and
// its child inserts. The caller has authenticated both: the tree against the
// header's state root, the coinbase coins against the block. The state is
// kept in memory, its whole tree with it, and belongs to no store until a
// store is flushed at this block. False, recording nothing, when the
// frontier is not one a chain could have, or when a coin is on the wrong
// side (V2CoinIsPendingAt).
bool ImportV2BlockStateCoinsAndMonetary(
    const BlockHash &blockHash,
    const std::vector<lotus::v2::Coin> &coins,
    const lotus::v2::MonetaryState &monetary_state,
    const lotus::v2::HeaderHistoryFrontier &history_frontier,
    const std::vector<lotus::v2::Coin> &pending_coinbase,
    uint32_t nBits,
    bool is_tip = true);
/**
 * The monetary state a block of these bits leaves, from its parent's state.
 * It depends on nothing else about the block. The history root is left zero
 * for the caller to set.
 */
lotus::v2::MonetaryState
AdvanceV2MonetaryStateForBlock(const lotus::v2::MonetaryState &parent_mon_state,
                               uint32_t nBits);
/**
 * L(tx), a transaction's linear cost.
 *
 * It is 2 cost units for each byte the transaction travels in, plus the
 * static charge of every script it reveals. Both are read from the
 * transaction alone; the coins it spends play no part, so a transaction can
 * be priced before any of them is looked up. Nothing is returned for a
 * transaction outside the VM's width limits; such a transaction is invalid.
 */
std::optional<uint64_t> V2TransactionLinearCost(const CTransaction &tx);
/**
 * The script term of L(tx): what the transaction is charged for the scripts
 * it reveals, its cost less 2 per byte. A block's total is limited by
 * GetMaxBlockScriptCost. Nothing is returned for a transaction that has no
 * cost.
 */
std::optional<uint64_t> V2TransactionScriptCost(const CTransaction &tx);
/**
 * The pricing function, which needs the script VM. The validation
 * code registers it at start-up; a program that never validates does not
 * link it. V2TransactionLinearCost remembers each price by the transaction's
 * hash.
 */
using V2TransactionCostFn = std::optional<uint64_t> (*)(const CTransaction &);
void SetV2TransactionCostFunction(V2TransactionCostFn fn);
/**
 * Looks up the output behind an outpoint, for callers that price transactions
 * against a UTXO tree.
 */
using V2OutputFinder =
    std::function<std::optional<lotus::v2::Output>(const lotus::v2::Outpoint &)>;
/**
 * A transaction's fee (TransactionFee) from the coins `find_spent` resolves
 * its inputs to. Zero for a coinbase, and for a transaction an input of which
 * is not found or which spends less than it creates: such a transaction is
 * invalid and is rejected where its inputs are checked.
 */
Amount V2TransactionFee(const CTransaction &tx,
                        const V2OutputFinder &find_spent);
/**
 * The coins a transaction creates in a block at nHeight: one for each output
 * that CreatesCoin, all with the terms its fee buys (CoinTermsOf). Every
 * builder of the state tree takes its new coins from here.
 */
std::vector<lotus::v2::Coin> V2CreatedCoins(const CTransaction &tx,
                                            uint64_t nHeight,
                                            uint64_t nParentMtp,
                                            const Amount fee,
                                            const lotus::v2::RentRate &rent);
/**
 * The coins of a block's coinbase that wait to enter the UTXO tree: one for
 * each spendable output, created at nHeight, with the coinbase flag. They
 * enter the tree of the block's child, never the block's own. Burn outputs
 * give none, and neither does the genesis block (height 0), whose
 * transactions are not connected.
 */
std::vector<lotus::v2::Coin>
V2PendingCoinbaseCoins(const CTransaction &coinbase, uint64_t nHeight,
                       uint64_t nParentMtp);
/**
 * Whether a coin that exists after the block at nHeight is one of that
 * block's coinbase coins, and so not yet in its tree. For callers that hold
 * the coins and not the coinbase. A coinbase coin cannot be spent in its own
 * block, so these are all of them.
 */
bool V2CoinIsPendingAt(const lotus::v2::Coin &coin, uint64_t nHeight);
/** Per-block work of a compact target, as the monetary state records it. */
lotus::v2::MonetaryInteger V2WorkFromBits(uint32_t nBits);
/**
 * The work a block of these bits adds to the header history tree: the same
 * number chain selection sums (GetBlockProof), as 32 little-endian bytes.
 */
lotus::v2::HistoryWork V2HistoryWorkOfBits(uint32_t nBits);
/**
 * Monetary state committed by the block with this hash at this height; the
 * initial state for genesis. False when this node does not hold it.
 */
bool GetV2CommittedMonetaryState(const BlockHash &blockHash, uint64_t nHeight,
                                 lotus::v2::MonetaryState &monetary_out);
/**
 * The price of coin lifespan in the block built on the block with this hash
 * at this height (lotus::v2::IndexedRentPerBlock of the monetary state that block
 * committed). Throws std::runtime_error when this node does not hold that
 * state.
 */
lotus::v2::RentRate V2RentRateAfter(const BlockHash &parentHash,
                                    uint64_t nParentHeight);
std::shared_ptr<const lotus::v2::SmtNode>
GetV2BlockUtxoRoot(const BlockHash &blockHash, bool *found_out = nullptr);
std::optional<CTxOut>
LookupV2SmtCoin(const std::shared_ptr<const lotus::v2::SmtNode> &root,
                const COutPoint &outpoint,
                uint32_t *height_out = nullptr,
                bool *coinbase_out = nullptr,
                uint64_t *fee_per_output_out = nullptr,
                uint64_t *expiration_height_out = nullptr);

#endif // BITCOIN_PRIMITIVES_BLOCK_H

