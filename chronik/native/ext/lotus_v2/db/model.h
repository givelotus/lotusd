// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef CHRONIK_NATIVE_EXT_LOTUS_V2_DB_MODEL_H
#define CHRONIK_NATIVE_EXT_LOTUS_V2_DB_MODEL_H

#include <chronik/native/codec/postcard.h>
#include <chronik/native/error.h>
#include <ext/lotus_v2/types.h>

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/**
 * Plain records of the Lotus V2 confirmed index (the `v2_index` env), ports
 * of chronik-db/src/v2_branch.rs, v2_explorer.rs and v2_asset.rs, with their
 * postcard encodings. Every encoding is byte-identical to Rust, since the
 * env is shared with (and dump-diffed against) the Rust Chronik.
 */
namespace chronik::native::lotus_v2 {

using Bytes32 = std::array<uint8_t, 32>;

/**
 * Schema cannot share a legacy Chronik database directory. Version 4 stores
 * node block-file positions instead of transaction and output copies.
 * Version 5: each transaction's stored size and checksum are those of its
 * bytes as they are in the block (version 4 held those of a re-encoding with
 * the coinbase input rewritten), so a version 4 index is not read.
 */
inline constexpr uint32_t SCHEMA_VERSION = 5;
/**
 * Shortest V2 transaction: the native codec rejects anything shorter (a
 * 16-byte header and at least one input).
 */
inline constexpr size_t MIN_TX_WIRE_BYTES = 58;
/** Shortest V2 transaction header (version, lock, input/output counts). */
inline constexpr size_t MIN_TX_HEADER_WIRE_BYTES = 16;
/** Shortest V2 input (a coinbase input without data). */
inline constexpr size_t MIN_INPUT_WIRE_BYTES = 42;
/** Shortest V2 spend input (no witnesses). */
inline constexpr size_t MIN_SPEND_WIRE_BYTES = 43;
/** Shortest V2 output. */
inline constexpr size_t MIN_OUTPUT_WIRE_BYTES = 43;
/** Shortest V2 branch witness. */
inline constexpr size_t MIN_WITNESS_WIRE_BYTES = 3;
/**
 * Staging reserved per wire byte of a block. Every per-element reservation
 * of a connect (branch.h, explorer.h), charged to the shortest wire encoding
 * of its element, stays within it (staging_covers_shortest_encodings test).
 */
// Legacy output: asset charge8192 + six1200-byte branch-record reservations,
// over nine wire bytes; seven covers explorer per-byte/chunk charges. This
// checked accounting ceiling is never passed to an allocator.
inline constexpr size_t MIN_LEGACY_OUTPUT_WIRE_BYTES = 9;
inline constexpr size_t STAGING_PER_WIRE_BYTE = 7 + (8192 + 6 * 1200 + 8) / 9;
/** Staging reserved once per block (framing, checkpoint, header facts). */
inline constexpr size_t STAGING_PER_BLOCK = 64 * 1024;

/**
 * v2_branch::Error. what() is the Rust Display text:
 *   Db       "V2 database: mdbx storage error: <detail>"
 *   Invalid  "invalid branch index transition: <detail>"
 *   Corrupt  "corrupt branch index encoding"
 *   Schema   "V2 index schema version <found> is incompatible with version
 *            <expected>; restart with -chronikreindex to rebuild the V2 index"
 *   Node     "V2 index node read: <detail>"
 */
class V2Error : public ChronikError {
public:
    enum class Kind { Db, Invalid, Corrupt, Schema, Node };

    static V2Error Db(const std::string &detail) {
        return V2Error(Kind::Db, detail,
                       "branch index database: mdbx storage error: " + detail);
    }
    static V2Error Invalid(std::string_view detail) {
        return V2Error(Kind::Invalid, std::string(detail),
                       "invalid branch index transition: " + std::string(detail));
    }
    static V2Error Corrupt() {
        return V2Error(Kind::Corrupt, "", "corrupt branch index encoding");
    }
    static V2Error Schema(uint32_t found, uint32_t expected) {
        return V2Error(Kind::Schema, "",
                       "branch index schema version " + std::to_string(found) +
                           " is incompatible with version " +
                           std::to_string(expected) +
                           "; restart with -chronikreindex to rebuild the branch "
                           "index");
    }
    static V2Error Node(const std::string &detail) {
        return V2Error(Kind::Node, detail, "branch index node read: " + detail);
    }

    Kind kind() const { return m_kind; }
    /** MdbxError text (Db) or the static reason (Invalid); empty if Corrupt. */
    const std::string &detail() const { return m_detail; }
    bool IsInvalid(std::string_view detail) const {
        return m_kind == Kind::Invalid && m_detail == detail;
    }

private:
    V2Error(Kind kind, std::string detail, const std::string &msg)
        : ChronikError(msg), m_kind(kind), m_detail(std::move(detail)) {}

    Kind m_kind;
    std::string m_detail;
};

[[noreturn]] inline void ThrowInvalid(std::string_view detail) {
    throw V2Error::Invalid(detail);
}
[[noreturn]] inline void ThrowCorrupt() { throw V2Error::Corrupt(); }

/**
 * Size bounds of the index (v2_branch::Bounds), derived from the consensus
 * block-size limit (the largest valid block's wire bytes). A block within
 * that limit always fits them: its transaction count, its created and
 * consumed outputs and the staging reserved for it are all bounded by its
 * wire bytes. The memory of one connect is linear in the block's size.
 */
class Bounds {
public:
    /**
     * Largest supported block-size limit: the largest for which every bound
     * below fits 64 bits (about 10^16 bytes). The consensus limit has no
     * ceiling, so the index must not have a lower one than its arithmetic
     * needs; sizes and positions in the index are 64-bit.
     */
    static constexpr uint64_t MAX_BLOCK_BYTES =
        (UINT64_MAX - STAGING_PER_BLOCK) / STAGING_PER_WIRE_BYTE;

    /** Bounds for blocks of at most `max_block_bytes` wire bytes. */
    explicit Bounds(uint64_t max_block_bytes) {
        if (max_block_bytes == 0 || max_block_bytes > MAX_BLOCK_BYTES) {
            ThrowInvalid("block size limit");
        }
        m_block_bytes = max_block_bytes;
    }
    /** Consensus block-size limit in wire bytes. */
    uint64_t BlockBytes() const { return m_block_bytes; }
    /** Most transactions a block within the limit can hold. */
    uint64_t Transactions() const { return m_block_bytes / MIN_TX_WIRE_BYTES; }
    /** Most created plus consumed outputs such a block can hold. */
    uint64_t Changes() const {
        return m_block_bytes / MIN_LEGACY_OUTPUT_WIRE_BYTES;
    }
    /**
     * Bound on the staging reserved for one block within the limit, and on
     * its receipt, undo and write batch.
     */
    uint64_t BatchBytes() const {
        return m_block_bytes * STAGING_PER_WIRE_BYTE + STAGING_PER_BLOCK;
    }
    bool operator==(const Bounds &) const = default;

private:
    uint64_t m_block_bytes;
};

/** Immutable deployment binding; all bytes are native V2 wire order. */
struct Binding {
    Bytes32 chain_id{};
    Bytes32 genesis{};
    Bytes32 profile{};
    bool operator==(const Binding &) const = default;
};

/** Confirmed checkpoint, including the explicitly indexed genesis. */
struct Anchor {
    Bytes32 block_id{};
    uint64_t height = 0;
    bool operator==(const Anchor &) const = default;
};

/** Payload or native framed-table byte interval in the exact transaction. */
struct WireRange {
    uint64_t offset = 0;
    uint64_t length = 0;
    bool operator==(const WireRange &) const = default;
    /** Throws Invalid("explorer wire range") on overflow or out of frame. */
    void Validate(uint64_t wire_size) const;
};

/** One native public witness, represented without large inline vectors. */
struct WitnessFact {
    WireRange script;
    WireRange siblings_table;
    uint32_t siblings_count = 0;
    WireRange arguments_table;
    uint32_t arguments_count = 0;
    bool operator==(const WitnessFact &) const = default;
};

/** Immutable creation fact resolved by the single DB owner before a spend. */
struct ResolvedCreation {
    OutPoint outpoint;
    Output output;
    TxLocation creation;
    bool operator==(const ResolvedCreation &) const = default;
};

struct StoredInputMeta;

/**
 * Input selectors (InputFact::flags): 1 spend, 2 coinbase, 3 mint; 4 and 5
 * the spend and the coinbase of a legacy transaction; 6 an expired spend, an
 * input that took a coin after its expiry height without its script; 7 a
 * read input, which names a coin without consuming it.
 */
inline constexpr uint8_t INPUT_EXPIRED_SPEND = 6;
inline constexpr uint8_t INPUT_READ = 7;
/** Whether an input with this selector consumes a coin. */
constexpr bool SpendsCoin(uint8_t flags) {
    return flags == 1 || flags == 4 || flags == INPUT_EXPIRED_SPEND;
}

/** Complete native input facts, by selector. */
struct InputFact {
    Bytes32 prev_txid{};
    uint32_t prev_index = 0;
    uint32_t sequence = 0;
    uint8_t flags = 0;
    uint8_t path_index = 0;
    bool has_coinbase_data = false;
    WireRange coinbase_data;
    std::vector<WitnessFact> witnesses;
    bool operator==(const InputFact &) const = default;
    /** Bounded persisted descriptor. */
    StoredInputMeta Metadata() const;
};

/** Required native transaction frame, never reconstructed from records. */
struct ExplorerTxFacts {
    Bytes wire;
    uint64_t lock = 0;
    std::vector<InputFact> inputs;
    bool operator==(const ExplorerTxFacts &) const = default;
};

/** Native header length. */
inline constexpr size_t HEADER_BYTES = 134;
using HeaderWire = std::array<uint8_t, HEADER_BYTES>;

/** Exact authenticated native header (genesis keeps a zero predecessor). */
struct ExplorerBlockFacts {
    HeaderWire header_wire{};
    bool operator==(const ExplorerBlockFacts &) const = default;
};

/**
 * Fixed transaction metadata with the transaction's position in the node's
 * block files (blkNNNNN.dat file number and byte offset) and the size and
 * seahash of its native wire, which every wire range here refers to.
 */
struct TxMeta {
    TxLocation location;
    uint64_t lock = 0;
    uint32_t input_count = 0;
    uint32_t output_count = 0;
    uint32_t file_num = 0;
    uint64_t data_pos = 0;
    uint64_t wire_size = 0;
    uint64_t wire_checksum = 0;
    bool operator==(const TxMeta &) const = default;
};

/** Fixed block metadata joined to canonical height. */
struct BlockMeta {
    Anchor anchor;
    HeaderWire header_wire{};
    uint32_t tx_count = 0;
    bool operator==(const BlockMeta &) const = default;
};

/**
 * Persisted input descriptor. A spend's prior output is not copied here; it
 * is read from the coin index when the input is queried.
 */
struct StoredInputMeta {
    Bytes32 prev_txid{};
    uint32_t prev_index = 0;
    uint32_t sequence = 0;
    uint8_t flags = 0;
    uint8_t path_index = 0;
    bool has_coinbase_data = false;
    WireRange coinbase_data;
    uint32_t witness_count = 0;
    bool operator==(const StoredInputMeta &) const = default;
};

/** Input descriptor with a count instead of an unbounded witness vector. */
struct InputMeta {
    Bytes32 prev_txid{};
    uint32_t prev_index = 0;
    uint32_t sequence = 0;
    uint8_t flags = 0;
    uint8_t path_index = 0;
    bool has_coinbase_data = false;
    WireRange coinbase_data;
    uint32_t witness_count = 0;
    std::optional<ResolvedCreation> resolved_creation;
    bool operator==(const InputMeta &) const = default;
    /** Public descriptor joined to the spent output's creation. */
    static InputMeta WithCreation(const StoredInputMeta &stored,
                                  std::optional<ResolvedCreation> creation) {
        return InputMeta{stored.prev_txid,     stored.prev_index,
                         stored.sequence,      stored.flags,
                         stored.path_index,    stored.has_coinbase_data,
                         stored.coinbase_data, stored.witness_count,
                         std::move(creation)};
    }
};

/** Confirmed native spend input, preserving its original input ordinal. */
struct SpentInput {
    OutPoint outpoint;
    uint32_t input_index = 0;
    bool operator==(const SpentInput &) const = default;
};

/** Position of a confirmed transaction in the node's block files. */
struct TxPos {
    /** Block file number (blkNNNNN.dat). */
    uint32_t file_num = 0;
    /** Byte offset of the serialized transaction in that file. */
    uint64_t data_pos = 0;
    auto operator<=>(const TxPos &) const = default;
};

/** A transaction from the authoritative committed block, in block order. */
struct ConfirmedTx {
    TxLocation location;
    std::vector<Output> outputs;
    std::vector<SpentInput> spends;
    ExplorerTxFacts explorer;
    /**
     * Position in the node's block files. The index stores it instead of
     * the transaction and reads the transaction back through its TxSource.
     */
    TxPos pos{};
    bool operator==(const ConfirmedTx &) const = default;
};

/** Confirmed-only transition. */
struct CommittedBlock {
    Anchor anchor;
    Anchor parent;
    std::vector<ConfirmedTx> transactions;
    ExplorerBlockFacts explorer;
    bool operator==(const CommittedBlock &) const = default;
};

/**
 * A confirmed transaction read back from the node's block files and
 * converted to its native facts, exactly as when its block was connected.
 */
struct NodeTx {
    TxId txid;
    TxHash txhash;
    std::vector<Output> outputs;
    std::vector<SpentInput> spends;
    ExplorerTxFacts explorer;
    bool operator==(const NodeTx &) const = default;
    static NodeTx From(const ConfirmedTx &tx) {
        return NodeTx{tx.location.txid, tx.location.txhash, tx.outputs,
                      tx.spends, tx.explorer};
    }
};

/**
 * Reads confirmed transactions from the node (v2_branch::TxSource). The
 * index stores only block-file positions; every transaction byte, output and
 * input it serves comes from here, checked against the identities, wire size
 * and checksum it recorded. LoadTx throws std::exception on a read failure.
 */
class TxSource {
public:
    virtual ~TxSource() = default;
    /** `coinbase` is true for the first transaction of its block. */
    virtual NodeTx LoadTx(const TxPos &pos, const TxId &txid,
                          bool coinbase) const = 0;
};

/**
 * In-memory TxSource for tests and tools (v2_branch::MemTxSource): a V2Db
 * opened with it records the transactions of every block it connects.
 */
class MemTxSource : public TxSource {
public:
    void Record(const CommittedBlock &block);
    /** Change a recorded transaction; returns whether it was recorded. */
    bool Modify(const TxId &txid, const std::function<void(NodeTx &)> &f);
    NodeTx LoadTx(const TxPos &pos, const TxId &txid,
                  bool coinbase) const override;

private:
    mutable std::mutex m_mutex;
    std::map<TxId, std::pair<TxPos, NodeTx>> m_txs;
};

using U128 = unsigned __int128;

/** Aggregate effects for one token in one canonical transaction. */
struct AssetEvent {
    Hash32 token_id;
    TxLocation location;
    U128 spent_units = 0;
    U128 output_units = 0;
    U128 explicit_burn_units = 0;
    U128 minted_units = 0;
    U128 implicit_burn_units = 0;
    bool has_mint_input = false;
    bool operator==(const AssetEvent &) const = default;
};

/** Covered-history occurrence counts. */
struct AssetSummary {
    Hash32 token_id;
    TxLocation first_seen;
    uint64_t event_count = 0;
    uint64_t output_count = 0;
    bool operator==(const AssetSummary &) const = default;
};

/**
 * Storage-read budget, shared by initial existence joins and page reads.
 * Every charge happens before the corresponding get/iterator advancement.
 */
class AssetReadBudget {
public:
    explicit AssetReadBudget(size_t limit) : m_limit(limit) {}
    size_t Reads() const { return m_reads; }
    size_t Remaining() const { return m_limit - m_reads; }
    /** Throws Invalid("asset read budget") when exhausted. */
    void Charge() {
        if (m_reads == m_limit) {
            ThrowInvalid("asset read budget");
        }
        ++m_reads;
    }

private:
    size_t m_limit;
    size_t m_reads = 0;
};

/**
 * Postcard (serde) codecs, field order as the Rust derives. Write() of an
 * invalid Output throws Corrupt (its serde adapter fails); Read() throws
 * postcard::Error on malformed input and Corrupt on an invalid Output frame.
 */
namespace codec {
using postcard::Reader;
using postcard::Writer;

inline void Write(Writer &w, const Bytes32 &v) { w.Raw(v); }
inline void Write(Writer &w, const Hash32 &v) { w.Raw(v.b); }
void Write(Writer &w, const Output &v);
void Write(Writer &w, const OutPoint &v);
/** native_serde::location == v2_branch::Loc: (block, height, idx, txid, hash) */
void Write(Writer &w, const TxLocation &v);
void Write(Writer &w, const Binding &v);
void Write(Writer &w, const Anchor &v);
void Write(Writer &w, const WireRange &v);
void Write(Writer &w, const WitnessFact &v);
void Write(Writer &w, const ResolvedCreation &v);
void Write(Writer &w, const InputFact &v);
void Write(Writer &w, const ExplorerTxFacts &v);
void Write(Writer &w, const ExplorerBlockFacts &v);
void Write(Writer &w, const TxMeta &v);
void Write(Writer &w, const BlockMeta &v);
void Write(Writer &w, const InputMeta &v);
void Write(Writer &w, const StoredInputMeta &v);
void Write(Writer &w, const AssetEvent &v);
void Write(Writer &w, const AssetSummary &v);

void Read(Reader &r, Bytes32 &v);
void Read(Reader &r, Hash32 &v);
void Read(Reader &r, Output &v);
void Read(Reader &r, OutPoint &v);
void Read(Reader &r, TxLocation &v);
void Read(Reader &r, Binding &v);
void Read(Reader &r, Anchor &v);
void Read(Reader &r, WireRange &v);
void Read(Reader &r, WitnessFact &v);
void Read(Reader &r, ResolvedCreation &v);
void Read(Reader &r, InputFact &v);
void Read(Reader &r, ExplorerTxFacts &v);
void Read(Reader &r, ExplorerBlockFacts &v);
void Read(Reader &r, TxMeta &v);
void Read(Reader &r, BlockMeta &v);
void Read(Reader &r, InputMeta &v);
void Read(Reader &r, StoredInputMeta &v);
void Read(Reader &r, AssetEvent &v);
void Read(Reader &r, AssetSummary &v);

template <typename T> void Write(Writer &w, const std::vector<T> &v) {
    w.SeqLen(v.size());
    for (const T &item : v) {
        Write(w, item);
    }
}
template <typename T> void Read(Reader &r, std::vector<T> &v) {
    const uint64_t n = r.SeqLen();
    v.clear();
    for (uint64_t i = 0; i < n; ++i) {
        T item{};
        Read(r, item);
        v.push_back(std::move(item));
    }
}
template <typename T> void Write(Writer &w, const std::optional<T> &v) {
    w.OptionTag(v.has_value());
    if (v) {
        Write(w, *v);
    }
}
template <typename T> void Read(Reader &r, std::optional<T> &v) {
    v.reset();
    if (r.OptionTag()) {
        T item{};
        Read(r, item);
        v = std::move(item);
    }
}

/** postcard::to_allocvec */
template <typename T> Bytes Encode(const T &v) {
    Bytes out;
    Writer w(out);
    Write(w, v);
    return out;
}
/** postcard::from_bytes (trailing bytes ignored); failure is Corrupt. */
template <typename T> T Decode(ByteView bytes) {
    T v{};
    try {
        Reader r(bytes);
        Read(r, v);
    } catch (const postcard::Error &) {
        ThrowCorrupt();
    }
    return v;
}
} // namespace codec

/** Hash32 from a 32-byte array (and back). */
inline Hash32 H(const Bytes32 &b) { return Hash32{b}; }

} // namespace chronik::native::lotus_v2

#endif // CHRONIK_NATIVE_EXT_LOTUS_V2_DB_MODEL_H
