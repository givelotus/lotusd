// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "utxo_tree_store.h"

#include "vendor/libmdbx/mdbx.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <system_error>
#include <utility>

// On-disk layout. Integers are little-endian unless stated otherwise.
//
//   nodes     hash[32]                  -> u32 refs || record
//   versions  block[32]                 -> u64 height || link[32] || u32 degree
//                                          || state
//                                          (link all zero = no link)
//   heights   be64 height || block[32]  -> empty   (ordered scan for pruning)
//   edges     block[32]                 -> u32 n || n x hash (v_only)
//                                          || rest x hash (link_only)
//             present exactly for the versions that have a link
//   links     link[32] || block[32]     -> empty   (who is attached to link)
//   meta      "store"                   -> magic[8] || u32 schema
//                                          || chain id[32]

namespace lotus::v2 {

namespace {

constexpr size_t HASH_SIZE = 32;
constexpr size_t REFS_SIZE = 4;
constexpr size_t VERSION_HEADER_SIZE = 8 + HASH_SIZE + 4;
constexpr size_t HEIGHT_KEY_SIZE = 8 + HASH_SIZE;
constexpr size_t LINK_KEY_SIZE = 2 * HASH_SIZE;

constexpr char META_KEY[] = "store";
constexpr uint8_t META_MAGIC[8] = {'U', 'T', 'X', 'O', 'T', 'R', 'E', 'E'};
constexpr uint32_t SCHEMA_VERSION = 1;
constexpr size_t META_SIZE = sizeof(META_MAGIC) + 4 + HASH_SIZE;

constexpr size_t MAX_POOLED_READ_TXNS = 64;

const Hash ZERO_HASH{};

[[noreturn]] void ThrowMdbx(int rc, const std::string &what) {
    throw UtxoTreeStoreError("utxo tree store: " + what + ": " +
                             mdbx_strerror(rc));
}

void Check(int rc, const char *what) {
    if (rc != MDBX_SUCCESS) {
        ThrowMdbx(rc, what);
    }
}

[[noreturn]] void ThrowCorrupt(const std::string &what) {
    throw UtxoTreeStoreError("utxo tree store is corrupt: " + what);
}

std::string HexStr(const Hash &hash) {
    static constexpr char DIGITS[] = "0123456789abcdef";
    std::string out;
    out.reserve(2 * hash.size());
    for (const uint8_t byte : hash) {
        out.push_back(DIGITS[byte >> 4]);
        out.push_back(DIGITS[byte & 15]);
    }
    return out;
}

void PutLE32(uint8_t *out, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        out[i] = uint8_t(value >> (8 * i));
    }
}

uint32_t GetLE32(const uint8_t *in) {
    uint32_t value = 0;
    for (int i = 0; i < 4; ++i) {
        value |= uint32_t{in[i]} << (8 * i);
    }
    return value;
}

void PutLE64(uint8_t *out, uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        out[i] = uint8_t(value >> (8 * i));
    }
}

uint64_t GetLE64(const uint8_t *in) {
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value |= uint64_t{in[i]} << (8 * i);
    }
    return value;
}

// Big-endian, so that byte order of the key is height order.
void PutBE64(uint8_t *out, uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        out[i] = uint8_t(value >> (8 * (7 - i)));
    }
}

uint64_t GetBE64(const uint8_t *in) {
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8) | in[i];
    }
    return value;
}

MDBX_val Val(const uint8_t *data, size_t size) {
    // MDBX never writes through a key or a value passed to it.
    return MDBX_val{const_cast<uint8_t *>(data), size};
}

MDBX_val Val(const Hash &hash) {
    return Val(hash.data(), hash.size());
}

MDBX_val Val(const std::vector<uint8_t> &bytes) {
    return Val(bytes.data(), bytes.size());
}

MDBX_val EmptyVal() {
    static const uint8_t NOTHING = 0;
    return Val(&NOTHING, 0);
}

const uint8_t *Bytes(const MDBX_val &val) {
    return static_cast<const uint8_t *>(val.iov_base);
}

Hash HashAt(const uint8_t *in) {
    Hash hash;
    std::memcpy(hash.data(), in, hash.size());
    return hash;
}

// Returns false when the key is absent. `out` points into the database and
// is only valid until the next write in the transaction or its end.
bool Get(MDBX_txn *txn, MDBX_dbi dbi, MDBX_val key, MDBX_val &out,
         const char *what) {
    const int rc = mdbx_get(txn, dbi, &key, &out);
    if (rc == MDBX_NOTFOUND) {
        return false;
    }
    Check(rc, what);
    return true;
}

void Put(MDBX_txn *txn, MDBX_dbi dbi, MDBX_val key, MDBX_val value,
         const char *what) {
    Check(mdbx_put(txn, dbi, &key, &value, MDBX_UPSERT), what);
}

// Deletes a key the caller has established must be there.
void DelExisting(MDBX_txn *txn, MDBX_dbi dbi, MDBX_val key, const char *what) {
    const int rc = mdbx_del(txn, dbi, &key, nullptr);
    if (rc == MDBX_NOTFOUND) {
        ThrowCorrupt(std::string(what) + ": entry is missing");
    }
    Check(rc, what);
}

uint64_t Entries(MDBX_txn *txn, MDBX_dbi dbi, const char *what) {
    MDBX_stat stat{};
    Check(mdbx_dbi_stat(txn, dbi, &stat, sizeof(stat)), what);
    return stat.ms_entries;
}

// Aborts the write transaction unless it was committed.
struct WriteTxn {
    MDBX_txn *txn{nullptr};

    WriteTxn(MDBX_env *env, const char *what) {
        Check(mdbx_txn_begin(env, nullptr, MDBX_TXN_READWRITE, &txn), what);
    }
    ~WriteTxn() {
        if (txn) {
            mdbx_txn_abort(txn);
        }
    }
    WriteTxn(const WriteTxn &) = delete;
    WriteTxn &operator=(const WriteTxn &) = delete;

    void Commit(const char *what) {
        // A failed commit has already ended the transaction.
        MDBX_txn *ending = std::exchange(txn, nullptr);
        Check(mdbx_txn_commit(ending), what);
    }
};

struct Cursor {
    MDBX_cursor *cursor{nullptr};

    Cursor(MDBX_txn *txn, MDBX_dbi dbi, const char *what) {
        Check(mdbx_cursor_open(txn, dbi, &cursor), what);
    }
    ~Cursor() { mdbx_cursor_close(cursor); }
    Cursor(const Cursor &) = delete;
    Cursor &operator=(const Cursor &) = delete;

    // Returns false at the end of the table.
    bool Get(MDBX_val &key, MDBX_val &value, MDBX_cursor_op op,
             const char *what) {
        const int rc = mdbx_cursor_get(cursor, &key, &value, op);
        if (rc == MDBX_NOTFOUND) {
            return false;
        }
        Check(rc, what);
        return true;
    }
};

struct VersionRow {
    uint64_t height{0};
    Hash link{}; // all zero = no link
    uint32_t degree{0};
    std::vector<uint8_t> state;
};

std::optional<VersionRow> GetVersion(MDBX_txn *txn, MDBX_dbi versions,
                                     const Hash &block) {
    MDBX_val value;
    if (!Get(txn, versions, Val(block), value, "read version")) {
        return std::nullopt;
    }
    if (value.iov_len < VERSION_HEADER_SIZE) {
        ThrowCorrupt("version " + HexStr(block) + " is truncated");
    }
    const uint8_t *in = Bytes(value);
    VersionRow row;
    row.height = GetLE64(in);
    row.link = HashAt(in + 8);
    row.degree = GetLE32(in + 8 + HASH_SIZE);
    row.state.assign(in + VERSION_HEADER_SIZE, in + value.iov_len);
    return row;
}

void PutVersion(MDBX_txn *txn, MDBX_dbi versions, const Hash &block,
                const VersionRow &row) {
    std::vector<uint8_t> value(VERSION_HEADER_SIZE + row.state.size());
    PutLE64(value.data(), row.height);
    std::memcpy(value.data() + 8, row.link.data(), HASH_SIZE);
    PutLE32(value.data() + 8 + HASH_SIZE, row.degree);
    std::copy(row.state.begin(), row.state.end(),
              value.begin() + VERSION_HEADER_SIZE);
    Put(txn, versions, Val(block), Val(value), "write version");
}

std::array<uint8_t, HEIGHT_KEY_SIZE> HeightKey(uint64_t height,
                                               const Hash &block) {
    std::array<uint8_t, HEIGHT_KEY_SIZE> key;
    PutBE64(key.data(), height);
    std::memcpy(key.data() + 8, block.data(), HASH_SIZE);
    return key;
}

std::array<uint8_t, LINK_KEY_SIZE> LinkKey(const Hash &link,
                                           const Hash &block) {
    std::array<uint8_t, LINK_KEY_SIZE> key;
    std::memcpy(key.data(), link.data(), HASH_SIZE);
    std::memcpy(key.data() + HASH_SIZE, block.data(), HASH_SIZE);
    return key;
}

struct Edge {
    std::vector<Hash> v_only;
    std::vector<Hash> link_only;
};

// The diff recorded when `block` was attached to its link. A version with a
// link always has one.
Edge GetEdge(MDBX_txn *txn, MDBX_dbi edges, const Hash &block) {
    MDBX_val value;
    if (!Get(txn, edges, Val(block), value, "read edge")) {
        ThrowCorrupt("version " + HexStr(block) +
                     " has a link but no recorded diff");
    }
    if (value.iov_len < 4 || (value.iov_len - 4) % HASH_SIZE != 0) {
        ThrowCorrupt("diff of version " + HexStr(block) + " has a bad size");
    }
    const uint8_t *in = Bytes(value);
    const size_t total = (value.iov_len - 4) / HASH_SIZE;
    const size_t v_only_count = GetLE32(in);
    if (v_only_count > total) {
        ThrowCorrupt("diff of version " + HexStr(block) + " has a bad count");
    }
    Edge edge;
    edge.v_only.reserve(v_only_count);
    edge.link_only.reserve(total - v_only_count);
    for (size_t i = 0; i < total; ++i) {
        (i < v_only_count ? edge.v_only : edge.link_only)
            .push_back(HashAt(in + 4 + i * HASH_SIZE));
    }
    return edge;
}

void PutEdge(MDBX_txn *txn, MDBX_dbi edges, const Hash &block,
             std::span<const UtxoTreeNodeRecord> v_only,
             std::span<const Hash> link_only) {
    if (v_only.size() > std::numeric_limits<uint32_t>::max()) {
        throw UtxoTreeStoreError("utxo tree store: diff of version " +
                                 HexStr(block) + " is too large");
    }
    std::vector<uint8_t> value(4 +
                               (v_only.size() + link_only.size()) * HASH_SIZE);
    PutLE32(value.data(), uint32_t(v_only.size()));
    uint8_t *out = value.data() + 4;
    for (const UtxoTreeNodeRecord &node : v_only) {
        out = std::copy(node.hash.begin(), node.hash.end(), out);
    }
    for (const Hash &hash : link_only) {
        out = std::copy(hash.begin(), hash.end(), out);
    }
    Put(txn, edges, Val(block), Val(value), "write edge");
}

// Splits a stored node value into its reference count and record. A stored
// node always has at least one reference.
uint32_t NodeRefs(const Hash &hash, const MDBX_val &value) {
    if (value.iov_len < REFS_SIZE) {
        ThrowCorrupt("node " + HexStr(hash) + " is truncated");
    }
    const uint32_t refs = GetLE32(Bytes(value));
    if (refs == 0) {
        ThrowCorrupt("node " + HexStr(hash) + " is stored with no reference");
    }
    return refs;
}

// One more group of versions contains the node.
void RefNode(MDBX_txn *txn, MDBX_dbi nodes, const UtxoTreeNodeRecord &node) {
    std::vector<uint8_t> value;
    MDBX_val stored;
    if (Get(txn, nodes, Val(node.hash), stored, "read node")) {
        const uint32_t refs = NodeRefs(node.hash, stored);
        if (refs == std::numeric_limits<uint32_t>::max()) {
            ThrowCorrupt("node " + HexStr(node.hash) +
                         " reference count overflows");
        }
        // Keep the stored record; `stored` dies with the write below.
        value.assign(Bytes(stored), Bytes(stored) + stored.iov_len);
        PutLE32(value.data(), refs + 1);
    } else {
        value.resize(REFS_SIZE + node.record.size());
        PutLE32(value.data(), 1);
        std::copy(node.record.begin(), node.record.end(),
                  value.begin() + REFS_SIZE);
    }
    Put(txn, nodes, Val(node.hash), Val(value), "write node");
}

// One group of versions that contained the node is gone.
void UnrefNode(MDBX_txn *txn, MDBX_dbi nodes, const Hash &hash) {
    MDBX_val stored;
    if (!Get(txn, nodes, Val(hash), stored, "read node")) {
        ThrowCorrupt("node " + HexStr(hash) +
                     " is released but not stored (reference underflow)");
    }
    const uint32_t refs = NodeRefs(hash, stored);
    if (refs == 1) {
        DelExisting(txn, nodes, Val(hash), "delete node");
        return;
    }
    std::vector<uint8_t> value(Bytes(stored), Bytes(stored) + stored.iov_len);
    PutLE32(value.data(), refs - 1);
    Put(txn, nodes, Val(hash), Val(value), "write node");
}

MDBX_dbi OpenTable(MDBX_txn *txn, const char *name, bool create, bool &found) {
    MDBX_dbi dbi = 0;
    const int rc = mdbx_dbi_open(
        txn, name, create ? MDBX_CREATE : MDBX_DB_DEFAULTS, &dbi);
    if (rc == MDBX_NOTFOUND && !create) {
        found = false;
        return 0;
    }
    Check(rc, "open table");
    found = true;
    return dbi;
}

} // namespace

// A read transaction borrowed from the pool for the duration of one call.
class UtxoTreeStore::ReadTxn {
public:
    explicit ReadTxn(const UtxoTreeStore &store)
        : m_store(store), m_txn(store.AcquireReadTxn()) {}
    ~ReadTxn() { m_store.ReleaseReadTxn(m_txn); }
    ReadTxn(const ReadTxn &) = delete;
    ReadTxn &operator=(const ReadTxn &) = delete;

    MDBX_txn *get() const { return m_txn; }

private:
    const UtxoTreeStore &m_store;
    MDBX_txn *m_txn;
};

UtxoTreeStore::UtxoTreeStore(const std::filesystem::path &dir,
                             const Hash &chain_id) {
    try {
        Open(dir, chain_id);
    } catch (...) {
        Close();
        throw;
    }
}

UtxoTreeStore::~UtxoTreeStore() {
    Close();
}

void UtxoTreeStore::Open(const std::filesystem::path &dir,
                         const Hash &chain_id) {
    const std::string dir_name = dir.string();

    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        throw UtxoTreeStoreError("utxo tree store: cannot create " + dir_name +
                                 ": " + ec.message());
    }

    Check(mdbx_env_create(&m_env), "mdbx_env_create");
    Check(mdbx_env_set_maxreaders(m_env, 256), "mdbx_env_set_maxreaders");
    Check(mdbx_env_set_maxdbs(m_env, 8), "mdbx_env_set_maxdbs");

    // The map may grow to the most MDBX can address with this page size:
    // 2^31 pages of 4096 bytes = 8 TiB (8,796,093,022,208 bytes). Only
    // address space is reserved; the file grows in 64 MiB steps.
    const intptr_t pagesize = 4096;
    const intptr_t size_lower = 1LL << 20;         // 1 MiB
    const intptr_t size_now = 16LL << 20;          // 16 MiB
    const intptr_t growth_step = 64LL << 20;       // 64 MiB
    const intptr_t shrink_threshold = 128LL << 20; // 128 MiB
    const intptr_t size_upper = mdbx_limits_dbsize_max(pagesize);
    if (size_upper < size_now) {
        throw UtxoTreeStoreError(
            "utxo tree store: MDBX reports no usable map size limit");
    }
    Check(mdbx_env_set_geometry(m_env, size_lower, size_now, size_upper,
                                growth_step, shrink_threshold, pagesize),
          "mdbx_env_set_geometry");

    const MDBX_env_flags_t env_flags = static_cast<MDBX_env_flags_t>(
        MDBX_SAFE_NOSYNC | MDBX_NOMETASYNC | MDBX_LIFORECLAIM |
        MDBX_NOSTICKYTHREADS | MDBX_NOMEMINIT);
#ifdef _WIN32
    const int open_rc = mdbx_env_openW(m_env, dir.c_str(), env_flags, 0600);
#else
    const int open_rc = mdbx_env_open(m_env, dir.c_str(), env_flags, 0600);
#endif
    if (open_rc != MDBX_SUCCESS) {
        ThrowMdbx(open_rc, "open " + dir_name);
    }

    // Bound the work that is not yet on disk between explicit syncs. These
    // thresholds are checked by commits; they are not a background timer.
    Check(mdbx_env_set_syncperiod(m_env, 1U << 16), // one second, 16.16 format
          "mdbx_env_set_syncperiod");
    Check(mdbx_env_set_syncbytes(m_env, 16U << 20), // 16 MiB
          "mdbx_env_set_syncbytes");

    struct Table {
        const char *name;
        uint32_t *dbi;
    };
    const Table tables[] = {
        {"nodes", &m_nodes},   {"versions", &m_versions},
        {"heights", &m_heights}, {"edges", &m_edges},
        {"links", &m_links},   {"meta", &m_meta},
    };

    WriteTxn write(m_env, "begin open transaction");

    // Either no table exists (a new store, created here in one transaction)
    // or all of them do. Table handles opened here stay valid once the
    // transaction commits.
    size_t found_count = 0;
    for (const Table &table : tables) {
        bool found = false;
        *table.dbi = OpenTable(write.txn, table.name, false, found);
        found_count += found ? 1 : 0;
    }

    std::array<uint8_t, META_SIZE> expected_meta;
    std::memcpy(expected_meta.data(), META_MAGIC, sizeof(META_MAGIC));
    PutLE32(expected_meta.data() + sizeof(META_MAGIC), SCHEMA_VERSION);
    std::memcpy(expected_meta.data() + sizeof(META_MAGIC) + 4, chain_id.data(),
                HASH_SIZE);
    const MDBX_val meta_key =
        Val(reinterpret_cast<const uint8_t *>(META_KEY), sizeof(META_KEY) - 1);

    if (found_count == 0) {
        for (const Table &table : tables) {
            bool found = false;
            *table.dbi = OpenTable(write.txn, table.name, true, found);
        }
        Put(write.txn, m_meta, meta_key,
            Val(expected_meta.data(), expected_meta.size()), "write meta");
    } else if (found_count != std::size(tables)) {
        throw UtxoTreeStoreError("utxo tree store in " + dir_name +
                                 " is corrupt: some of its tables are missing");
    } else {
        MDBX_val meta;
        if (!Get(write.txn, m_meta, meta_key, meta, "read meta")) {
            throw UtxoTreeStoreError("utxo tree store in " + dir_name +
                                     " is corrupt: it has no schema record");
        }
        if (meta.iov_len != META_SIZE ||
            std::memcmp(Bytes(meta), expected_meta.data(),
                        sizeof(META_MAGIC) + 4) != 0) {
            throw UtxoTreeStoreError(
                "utxo tree store in " + dir_name +
                " has an unknown schema; remove the directory to rebuild it");
        }
        if (std::memcmp(Bytes(meta), expected_meta.data(), META_SIZE) != 0) {
            throw UtxoTreeStoreError("utxo tree store in " + dir_name +
                                     " belongs to a different chain");
        }
    }
    write.Commit("commit open transaction");
}

void UtxoTreeStore::Close() noexcept {
    for (MDBX_txn *txn : m_read_txn_pool) {
        mdbx_txn_abort(txn);
    }
    m_read_txn_pool.clear();
    if (m_env) {
        // Syncs what is pending; a failure here has nobody to report to, and
        // the next start checks the store against the chain anyway.
        mdbx_env_close_ex(m_env, false);
        m_env = nullptr;
    }
}

MDBX_txn *UtxoTreeStore::AcquireReadTxn() const {
    {
        std::lock_guard<std::mutex> lock(m_read_txn_mutex);
        if (!m_read_txn_pool.empty()) {
            MDBX_txn *txn = m_read_txn_pool.back();
            m_read_txn_pool.pop_back();
            const int rc = mdbx_txn_renew(txn);
            if (rc == MDBX_SUCCESS) {
                return txn;
            }
            mdbx_txn_abort(txn);
            ThrowMdbx(rc, "renew read transaction");
        }
    }
    MDBX_txn *txn = nullptr;
    Check(mdbx_txn_begin(m_env, nullptr, MDBX_TXN_RDONLY, &txn),
          "begin read transaction");
    return txn;
}

void UtxoTreeStore::ReleaseReadTxn(MDBX_txn *txn) const noexcept {
    // Reset gives up the snapshot, so an idle pooled transaction does not
    // hold back page reclamation.
    if (mdbx_txn_reset(txn) != MDBX_SUCCESS) {
        mdbx_txn_abort(txn);
        return;
    }
    std::lock_guard<std::mutex> lock(m_read_txn_mutex);
    if (m_read_txn_pool.size() < MAX_POOLED_READ_TXNS) {
        m_read_txn_pool.push_back(txn);
    } else {
        mdbx_txn_abort(txn);
    }
}

std::optional<std::vector<uint8_t>>
UtxoTreeStore::ReadNode(const Hash &hash) const {
    ReadTxn read(*this);
    MDBX_val value;
    if (!Get(read.get(), m_nodes, Val(hash), value, "read node")) {
        return std::nullopt;
    }
    NodeRefs(hash, value);
    return std::vector<uint8_t>(Bytes(value) + REFS_SIZE,
                                Bytes(value) + value.iov_len);
}

std::optional<UtxoTreeVersion>
UtxoTreeStore::ReadVersion(const Hash &block) const {
    ReadTxn read(*this);
    std::optional<VersionRow> row = GetVersion(read.get(), m_versions, block);
    if (!row) {
        return std::nullopt;
    }
    UtxoTreeVersion version;
    version.height = row->height;
    if (row->link != ZERO_HASH) {
        version.link = row->link;
    }
    version.degree = row->degree;
    version.state = std::move(row->state);
    return version;
}

bool UtxoTreeStore::HasVersion(const Hash &block) const {
    ReadTxn read(*this);
    MDBX_val value;
    return Get(read.get(), m_versions, Val(block), value, "read version");
}

bool UtxoTreeStore::CommitVersion(const Hash &block, uint64_t height,
                                  const std::optional<Hash> &link,
                                  std::span<const uint8_t> state,
                                  std::span<const UtxoTreeNodeRecord> v_only,
                                  std::span<const Hash> link_only) {
    std::lock_guard<std::mutex> lock(m_write_mutex);
    WriteTxn write(m_env, "begin commit of version");
    MDBX_txn *txn = write.txn;

    // First of all: a block that already has a version is left alone, even
    // when the link it was first attached to is gone by now.
    MDBX_val existing;
    if (Get(txn, m_versions, Val(block), existing, "read version")) {
        return false;
    }

    // The zero hash means "no link" on disk, so it cannot name a version.
    if (block == ZERO_HASH || (link && *link == ZERO_HASH)) {
        throw UtxoTreeStoreError(
            "utxo tree store: the zero hash cannot name a version");
    }

    VersionRow row;
    row.height = height;
    row.state.assign(state.begin(), state.end());

    if (link) {
        std::optional<VersionRow> link_row = GetVersion(txn, m_versions, *link);
        if (!link_row) {
            throw UtxoTreeStoreError("utxo tree store: version " +
                                     HexStr(block) + " is attached to " +
                                     HexStr(*link) + ", which is not retained");
        }
        if (link_row->degree == std::numeric_limits<uint32_t>::max()) {
            ThrowCorrupt("version " + HexStr(*link) + " degree overflows");
        }
        // Nodes of the link's tree are stored; a diff naming one that is not
        // would only surface as an underflow when a version is dropped.
        for (const Hash &hash : link_only) {
            MDBX_val stored;
            if (!Get(txn, m_nodes, Val(hash), stored, "read node")) {
                throw UtxoTreeStoreError(
                    "utxo tree store: version " + HexStr(block) +
                    " names node " + HexStr(hash) +
                    " as part of its link's tree, but it is not stored");
            }
        }
        row.link = *link;
        row.degree = 1;
        link_row->degree += 1;
        PutVersion(txn, m_versions, *link, *link_row);
        PutEdge(txn, m_edges, block, v_only, link_only);
        const auto link_key = LinkKey(*link, block);
        Put(txn, m_links, Val(link_key.data(), link_key.size()), EmptyVal(),
            "write link index");
    } else if (!link_only.empty()) {
        throw UtxoTreeStoreError("utxo tree store: version " + HexStr(block) +
                                 " has no link but names nodes of one");
    }

    for (const UtxoTreeNodeRecord &node : v_only) {
        RefNode(txn, m_nodes, node);
    }

    PutVersion(txn, m_versions, block, row);
    const auto height_key = HeightKey(height, block);
    Put(txn, m_heights, Val(height_key.data(), height_key.size()), EmptyVal(),
        "write height index");

    write.Commit("commit version");
    return true;
}

// Drops `block` when it has exactly one edge. See the header for why that is
// the only case in which the recorded diffs say which nodes to release.
bool UtxoTreeStore::DropInTxn(MDBX_txn *txn, const Hash &block) {
    const std::optional<VersionRow> row = GetVersion(txn, m_versions, block);
    if (!row || row->degree != 1) {
        return false;
    }

    if (row->link != ZERO_HASH) {
        // The one edge is this version's own link: release what this version
        // has and its link does not.
        const Edge edge = GetEdge(txn, m_edges, block);
        for (const Hash &hash : edge.v_only) {
            UnrefNode(txn, m_nodes, hash);
        }
        std::optional<VersionRow> link_row =
            GetVersion(txn, m_versions, row->link);
        if (!link_row || link_row->degree == 0) {
            ThrowCorrupt("version " + HexStr(block) + " is attached to " +
                         HexStr(row->link) + ", which does not account for it");
        }
        link_row->degree -= 1;
        PutVersion(txn, m_versions, row->link, *link_row);
        DelExisting(txn, m_edges, Val(block), "delete edge");
        const auto link_key = LinkKey(row->link, block);
        DelExisting(txn, m_links, Val(link_key.data(), link_key.size()),
                    "delete link index");
    } else {
        // The one edge is another version's link to this one: release what
        // this version has and that version does not. That version is left
        // without a link.
        Hash other;
        {
            const auto first_key = LinkKey(block, ZERO_HASH);
            MDBX_val key = Val(first_key.data(), first_key.size());
            MDBX_val value;
            Cursor cursor(txn, m_links, "open link index");
            if (!cursor.Get(key, value, MDBX_SET_RANGE, "read link index") ||
                key.iov_len != LINK_KEY_SIZE ||
                std::memcmp(Bytes(key), block.data(), HASH_SIZE) != 0) {
                ThrowCorrupt("version " + HexStr(block) +
                             " has an edge that the link index does not know");
            }
            other = HashAt(Bytes(key) + HASH_SIZE);
        }
        std::optional<VersionRow> other_row =
            GetVersion(txn, m_versions, other);
        if (!other_row || other_row->link != block || other_row->degree == 0) {
            ThrowCorrupt("version " + HexStr(other) +
                         " is indexed as attached to " + HexStr(block) +
                         " but is not");
        }
        const Edge edge = GetEdge(txn, m_edges, other);
        for (const Hash &hash : edge.link_only) {
            UnrefNode(txn, m_nodes, hash);
        }
        other_row->link = ZERO_HASH;
        other_row->degree -= 1;
        PutVersion(txn, m_versions, other, *other_row);
        DelExisting(txn, m_edges, Val(other), "delete edge");
        const auto link_key = LinkKey(block, other);
        DelExisting(txn, m_links, Val(link_key.data(), link_key.size()),
                    "delete link index");
    }

    DelExisting(txn, m_versions, Val(block), "delete version");
    const auto height_key = HeightKey(row->height, block);
    DelExisting(txn, m_heights, Val(height_key.data(), height_key.size()),
                "delete height index");
    return true;
}

bool UtxoTreeStore::DropVersion(const Hash &block) {
    std::lock_guard<std::mutex> lock(m_write_mutex);
    WriteTxn write(m_env, "begin drop of version");
    if (!DropInTxn(write.txn, block)) {
        return false;
    }
    write.Commit("commit drop of version");
    return true;
}

bool UtxoTreeStore::DropUnlinkedVersion(
    const Hash &block,
    const std::function<void(const ReleaseNode &release)> &walk) {
    std::lock_guard<std::mutex> lock(m_write_mutex);
    WriteTxn write(m_env, "begin drop of unlinked version");
    MDBX_txn *txn = write.txn;
    const std::optional<VersionRow> row = GetVersion(txn, m_versions, block);
    if (!row || row->degree != 0 ||
        Entries(txn, m_versions, "count versions") < 2) {
        return false;
    }
    if (row->link != ZERO_HASH) {
        ThrowCorrupt("version " + HexStr(block) + " has a link but no edge");
    }
    // The version is alone in its group for each of its nodes.
    walk([&](const Hash &hash) { UnrefNode(txn, m_nodes, hash); });
    DelExisting(txn, m_versions, Val(block), "delete version");
    const auto height_key = HeightKey(row->height, block);
    DelExisting(txn, m_heights, Val(height_key.data(), height_key.size()),
                "delete height index");
    write.Commit("commit drop of unlinked version");
    return true;
}

size_t UtxoTreeStore::Prune(uint64_t below_height) {
    std::lock_guard<std::mutex> lock(m_write_mutex);
    WriteTxn write(m_env, "begin prune");

    // The height index is in ascending (height, block hash) order.
    std::vector<Hash> candidates;
    {
        Cursor cursor(write.txn, m_heights, "open height index");
        MDBX_val key;
        MDBX_val value;
        bool more = cursor.Get(key, value, MDBX_FIRST, "read height index");
        while (more) {
            if (key.iov_len != HEIGHT_KEY_SIZE) {
                ThrowCorrupt("height index entry has a bad size");
            }
            if (GetBE64(Bytes(key)) >= below_height) {
                break;
            }
            candidates.push_back(HashAt(Bytes(key) + 8));
            more = cursor.Get(key, value, MDBX_NEXT, "read height index");
        }
    }

    // Dropping a version can make its neighbour droppable, and that
    // neighbour may sort earlier, so repeat until a pass changes nothing.
    size_t dropped = 0;
    bool progress = true;
    while (progress) {
        progress = false;
        std::vector<Hash> remaining;
        for (const Hash &block : candidates) {
            if (DropInTxn(write.txn, block)) {
                ++dropped;
                progress = true;
            } else {
                remaining.push_back(block);
            }
        }
        candidates = std::move(remaining);
    }

    if (dropped != 0) {
        write.Commit("commit prune");
    }
    return dropped;
}

void UtxoTreeStore::Sync() {
    // MDBX_RESULT_TRUE: there was nothing left to sync.
    const int rc = mdbx_env_sync_ex(m_env, true, false);
    if (rc != MDBX_SUCCESS && rc != MDBX_RESULT_TRUE) {
        ThrowMdbx(rc, "sync");
    }
}

std::vector<UtxoTreeVersionInfo> UtxoTreeStore::ListVersions() const {
    ReadTxn read(*this);
    std::vector<UtxoTreeVersionInfo> out;
    {
        Cursor cursor(read.get(), m_heights, "open height index");
        MDBX_val key;
        MDBX_val value;
        bool more = cursor.Get(key, value, MDBX_FIRST, "read height index");
        while (more) {
            if (key.iov_len != HEIGHT_KEY_SIZE) {
                ThrowCorrupt("height index entry has a bad size");
            }
            UtxoTreeVersionInfo info;
            info.height = GetBE64(Bytes(key));
            info.block = HashAt(Bytes(key) + 8);
            const std::optional<VersionRow> row =
                GetVersion(read.get(), m_versions, info.block);
            if (!row || row->height != info.height) {
                ThrowCorrupt("height index names version " +
                             HexStr(info.block) +
                             ", which is missing or at another height");
            }
            if (row->link != ZERO_HASH) {
                info.link = row->link;
            }
            info.degree = row->degree;
            out.push_back(info);
            more = cursor.Get(key, value, MDBX_NEXT, "read height index");
        }
    }
    if (out.size() != Entries(read.get(), m_versions, "count versions")) {
        ThrowCorrupt("height index and versions disagree");
    }
    return out;
}

uint64_t UtxoTreeStore::NodeCount() const {
    ReadTxn read(*this);
    return Entries(read.get(), m_nodes, "count nodes");
}

uint64_t UtxoTreeStore::VersionCount() const {
    ReadTxn read(*this);
    return Entries(read.get(), m_versions, "count versions");
}

void UtxoTreeStore::ForEachNode(
    const std::function<void(const Hash &hash, uint32_t refs,
                             std::span<const uint8_t> record)> &fn) const {
    ReadTxn read(*this);
    Cursor cursor(read.get(), m_nodes, "open nodes");
    MDBX_val key;
    MDBX_val value;
    bool more = cursor.Get(key, value, MDBX_FIRST, "read nodes");
    while (more) {
        if (key.iov_len != HASH_SIZE) {
            ThrowCorrupt("node key has a bad size");
        }
        const Hash hash = HashAt(Bytes(key));
        const uint32_t refs = NodeRefs(hash, value);
        fn(hash, refs,
           std::span<const uint8_t>(Bytes(value) + REFS_SIZE,
                                    value.iov_len - REFS_SIZE));
        more = cursor.Get(key, value, MDBX_NEXT, "read nodes");
    }
}

} // namespace lotus::v2
