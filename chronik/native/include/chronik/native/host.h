// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef CHRONIK_NATIVE_HOST_H
#define CHRONIK_NATIVE_HOST_H

#include <chronik/native/types.h>

#include <array>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace chronik::native {

/** error = "<TransactionError>: <msg>" */
struct BroadcastResult {
    bool ok{};
    TxId txid;
    std::string error;
};
struct FeeRateInfo {
    int64_t sats_per_kb{};
    uint32_t vsize{};
};
/** Relay fee rate for a transaction entering the next block. */
struct IndexedFeeRate {
    /** Atoms per 1,000 cost units. */
    uint64_t atoms_per_kcu{};
    /** Height of the tip the rate was computed on. */
    uint64_t height{};
    /** The floor rate of the same tip: atoms per 1,000 cost units. */
    uint64_t floor_atoms_per_kcu{};
    /** Dust limit of the block built on that tip, in atoms. */
    uint64_t dust_limit_atoms{};
    /** Rent rate of that block: atoms per block times 2^32, in decimal. */
    std::string rent_atoms_per_block_q32;
    /** Block id (digest bytes) of the tip at `height`, read with the rate. */
    std::array<uint8_t, 32> block_id{};
};
/** The consensus size limit of the block that follows the tip. */
struct NextBlockSizeLimit {
    /** Largest size in bytes the next block may declare. */
    uint64_t limit{};
    /** Median declared size of the window, in bytes. */
    uint64_t median{};
    /** How many of the window's slots hold a block. */
    uint32_t window{};
    /** Height of the tip the limit was computed on. */
    uint64_t height{};
};
/**
 * How long coins live on the node's network, with what turns an expiry
 * height into a time. A coin that is not a coinbase lives min_blocks plus the
 * blocks its fee share pays rent for (IndexedFeeRate's rent), up to
 * max_blocks.
 */
struct CoinLifespan {
    /** Height of the node's tip. */
    uint64_t height{};
    /** Seconds the network aims to leave between blocks. */
    uint32_t target_block_interval_seconds{};
    uint64_t min_blocks{};
    uint64_t max_blocks{};
};
/** Spent coins NOT resolved */
struct DecodedTx {
    bool ok{};
    Tx tx;
    std::string error;
};
enum class LogLevel { Info, InfoNoRateLimit, Debug };

struct SpentCoinLookup {
    std::vector<OutPoint> not_found;
    std::vector<OutPoint> to_uncache;
};

/**
 * Everything the indexer core needs from the node. Thread rules:
 *  - Every method is callable from any Chronik thread (writer, query pool,
 *    init).
 *  - The core NEVER calls a Host method while holding its exclusive state
 *    lock.
 *  - Methods may take host locks (cs_main, mempool.cs) internally and must
 *    not call back into Chronik.
 * Errors: return values for expected misses; throw std::runtime_error for I/O
 * corruption (the core maps it to FatalError on the writer, 500 on queries).
 */
class Host {
public:
    virtual ~Host() = default;
    virtual const HostCapabilities &Capabilities() const = 0;

    // ---- chain view (validated/active chainstate only) ----
    virtual std::optional<BlockInfo> ActiveTip() const = 0;
    /** Any branch */
    virtual std::optional<BlockInfo> LookupBlock(const BlockHash &) const = 0;
    virtual std::optional<BlockInfo> ActiveAtHeight(int32_t height) const = 0;
    /** Last common active ancestor */
    virtual std::optional<BlockInfo> FindFork(const BlockHash &) const = 0;
    virtual BlockHash GenesisHash() const = 0;
    /**
     * Exact raw header bytes (80 ABC/BCHN/Core, 160 Lotus V1, 134 Lotus V2,
     * variable Doged AuxPoW).
     */
    virtual Bytes RawHeader(const BlockInfo &) const = 0;
    /** Batch form; returns a prefix if the range runs past the active tip. */
    virtual std::vector<Bytes> RawHeadersByRange(int32_t start,
                                                 int32_t end) const = 0;

    // ---- immutable block storage (no cs_main needed by contract) ----
    /**
     * Load + decode block, spent coins from undo, per-tx data_pos/undo_pos
     * (host computes first-tx offset: header size [+ vMetadata] +
     * CompactSize(n_tx), witness-aware sizes).
     */
    virtual Block LoadBlock(const BlockInfo &) const = 0;
    virtual Tx LoadTx(uint32_t file_num, uint64_t data_pos,
                      uint64_t undo_pos) const = 0;
    virtual Bytes LoadRawTx(uint32_t file_num, uint64_t data_pos) const = 0;

    // ---- mempool / relay ----
    /** Accepts trailing bytes, like Rust TxMut::deser */
    virtual DecodedTx DecodeRawTx(std::span<const uint8_t> raw) const = 0;
    /** Fill inputs[i].coin from CoinsTip+mempool view (broadcast checks). */
    virtual SpentCoinLookup LookupSpentCoins(Tx &tx) const = 0;
    virtual void UncacheCoins(std::span<const OutPoint>) const = 0;
    virtual BroadcastResult Broadcast(std::span<const uint8_t> raw,
                                      int64_t max_fee_sats) const = 0;
    /** Host default max raw-tx fee for a tx of this size */
    virtual int64_t CalcMaxFee(size_t tx_size) const = 0;
    virtual std::optional<FeeRateInfo> MempoolFeeRate(const TxId &) const = 0;
    virtual int64_t EstimateFeeRateSatsPerKb() const = 0;
    /**
     * The rate the node's mempool asks: a transaction of cost C_tx with n
     * token outputs that spends m coins owes
     * 1092 * n + max(0, ceil(C_tx * rate / 1000) - dust * m) atoms, dust
     * being the node's indexed dust limit (546 at launch). nullopt
     * when the node has no such rate or cannot price.
     */
    virtual std::optional<IndexedFeeRate> GetIndexedFeeRate() const {
        return std::nullopt;
    }
    /** nullopt when the node has no such rule or no chain tip. */
    virtual std::optional<NextBlockSizeLimit> GetNextBlockSizeLimit() const {
        return std::nullopt;
    }
    /**
     * The node's coin lifespan rule and tip height. nullopt when the node's
     * coins do not expire.
     */
    virtual std::optional<CoinLifespan> GetCoinLifespan() const {
        return std::nullopt;
    }
    /**
     * For each outpoint, the expiry height in the node's record of that
     * coin: from a block at this height on, anyone may spend it. nullopt for an
     * outpoint the node holds no unspent confirmed coin for, and for all of
     * them when the node's coins do not expire. The answer has one entry per
     * outpoint, in order, read from one view of the coin set.
     */
    virtual std::vector<std::optional<uint64_t>>
    CoinExpiryHeights(std::span<const OutPoint> outpoints) const {
        return std::vector<std::optional<uint64_t>>(outpoints.size());
    }
    /**
     * The token a coin carries, read from the script Chronik indexed for it
     * (Lotus: the output frame, which holds HAS_TOKEN and the token id);
     * nullopt for a native coin and on hosts without such tokens. The same
     * rule fills TxOutput::token_id of the host's own outputs. Asked only
     * for coins that are not legacy.
     */
    virtual std::optional<Hash32> CoinTokenId(ByteView script) const {
        return std::nullopt;
    }
    /** nullopt <=> capability absent (Core/BCHN); core reports false. */
    virtual std::optional<bool>
    IsFinalizedPreConsensus(const TxId &) const = 0;
    /**
     * For each txid, in order, whether the node holds it frozen now: a member
     * of a complete frozen Snowstorm layer on its current tip. Asked at query
     * time and never stored, since a freeze changes nothing in the mempool.
     * All false while Snowstorm is off for the tip, and on hosts without it.
     */
    virtual std::vector<bool> AreFrozen(const std::vector<TxId> &txids) const {
        return std::vector<bool>(txids.size(), false);
    }
    /**
     * Waits until every event already published by the node has been applied
     * by Chronik.
     */
    virtual void SyncWithIndexer() const = 0;

    // ---- process ----
    virtual bool ShutdownRequested() const = 0;
    virtual void FatalError(std::string_view log_msg,
                            std::string_view user_msg) const = 0;
    /**
     * Info: rate-limited node log (Rust `log!`); InfoNoRateLimit: Rust
     * `log_no_ratelimit!`; Debug: only with -debug=chronik (`log_chronik!`).
     */
    virtual void Log(LogLevel level, std::string_view msg) const = 0;
    virtual std::string FormatFullVersion() const = 0;
    /** scripthash, key hashing */
    virtual void Sha256(std::span<const uint8_t>, uint8_t out[32]) const = 0;
};

} // namespace chronik::native

#endif // CHRONIK_NATIVE_HOST_H
