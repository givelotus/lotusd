// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "utxo_tree_store.h"

#include "vendor/libmdbx/mdbx.h"

#include <crypto/siphash.h>
#include <span.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string_view>
#include <system_error>
#include <utility>

// On-disk layout. Integers are little-endian.
//
//   nodes         hash[32]   -> record || check[8]
//   block_states  block[32]  -> u64 height || state || check[8]
//   meta          "store"    -> magic[8] || u32 schema || chain id[32]
//                 "flushed"  -> block[32] || check[8]  (absent in a new store)
//
// `check` is SipHash-2-4 of the table's name, the key and everything before
// it in the value. Every value is checked when it is read, before any of it
// is used: a record the tree's own hashes do not cover (the depths, keys and
// sums an interior node keeps of its children, which are used before the
// child is read) is covered by this. The "store" record is compared whole.

namespace lotus::v2 {

namespace {

constexpr size_t HASH_SIZE = 32;
constexpr size_t HEIGHT_SIZE = 8;

constexpr char META_KEY[] = "store";
constexpr uint8_t META_MAGIC[8] = {'U', 'T', 'X', 'O', 'T', 'R', 'E', 'E'};
constexpr char FLUSHED_KEY[] = "flushed";
// 3: a block's state ends with the block's difficulty bits.
// 4: every value but the "store" record ends with its check.
// 5: a block's coinbase coins enter the tree with the block's child, and a
//    block's state ends with those coins, which are not in its tree.
constexpr uint32_t SCHEMA_VERSION = 5;
constexpr size_t META_SIZE = sizeof(META_MAGIC) + 4 + HASH_SIZE;

constexpr size_t MAX_POOLED_READ_TXNS = 64;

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
    for (size_t i = hash.size(); i-- > 0;) {
        const uint8_t byte = hash[i];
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

void PutLE64(uint8_t *out, uint64_t value) {
    for (int i = 0; i < 8; ++i) {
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

uint64_t GetLE64(const uint8_t *in) {
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value |= uint64_t{in[i]} << (8 * i);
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

MDBX_val Val(std::span<const uint8_t> bytes) {
    return Val(bytes.data(), bytes.size());
}

MDBX_val KeyVal(const char *key) {
    return Val(reinterpret_cast<const uint8_t *>(key), std::strlen(key));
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

uint64_t Entries(MDBX_txn *txn, MDBX_dbi dbi, const char *what) {
    MDBX_stat stat{};
    Check(mdbx_dbi_stat(txn, dbi, &stat, sizeof(stat)), what);
    return stat.ms_entries;
}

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

// What a value is checked against. Not a secret: it finds damage, it does
// not stop anyone who can write the file.
constexpr size_t CHECK_SIZE = 8;
constexpr uint64_t CHECK_K0 = 0x6c6f7475732d7574; // "lotus-ut"
constexpr uint64_t CHECK_K1 = 0x786f2d747265652e; // "xo-tree."

uint64_t CheckOf(std::string_view table, std::span<const uint8_t> key,
                 std::span<const uint8_t> body) {
    // Whole words first: CSipHasher takes them only before any bytes.
    return CSipHasher(CHECK_K0, CHECK_K1)
        .Write(uint64_t{table.size()})
        .Write(uint64_t{key.size()})
        .Write(MakeUCharSpan(table))
        .Write(key)
        .Write(body)
        .Finalize();
}

std::span<const uint8_t> SpanOf(const MDBX_val &val) {
    return {Bytes(val), val.iov_len};
}

// The value to store: `body` followed by its check.
std::vector<uint8_t> Sealed(std::string_view table,
                            std::span<const uint8_t> key,
                            std::span<const uint8_t> body) {
    std::vector<uint8_t> value(body.size() + CHECK_SIZE);
    std::copy(body.begin(), body.end(), value.begin());
    PutLE64(value.data() + body.size(), CheckOf(table, key, body));
    return value;
}

constexpr char NODES[] = "nodes";
constexpr char BLOCK_STATES[] = "block_states";
constexpr char META[] = "meta";

// The record an error names.
std::string RecordName(std::string_view table, const MDBX_val &key) {
    if (key.iov_len == HASH_SIZE) {
        const std::string hash = HexStr(HashAt(Bytes(key)));
        return table == NODES ? "node " + hash : "the state of block " + hash;
    }
    return "the " + std::string(static_cast<const char *>(key.iov_base),
                                key.iov_len) +
           " record";
}

// The body of a stored value, once its check holds.
std::span<const uint8_t> Opened(std::string_view table, const MDBX_val &key,
                                const MDBX_val &value) {
    if (value.iov_len < CHECK_SIZE) {
        ThrowCorrupt(RecordName(table, key) + " is truncated");
    }
    const std::span<const uint8_t> body(Bytes(value),
                                        value.iov_len - CHECK_SIZE);
    if (GetLE64(Bytes(value) + body.size()) !=
        CheckOf(table, SpanOf(key), body)) {
        ThrowCorrupt(RecordName(table, key) + " does not match its check");
    }
    return body;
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

// Structural check of every page and B-tree entry in the MDBX environment.
// Called only when opening a store after an unclean shutdown (non-empty
// mdbx.lck): clean closes truncate mdbx.lck to 0 bytes in libmdbx's
// lck_destroy(), so a clean open skips this check completely.
void CheckStructure(MDBX_env *env, const std::string &dir_name) {
    struct ChkContext {
        MDBX_chk_context_t base{};
        std::string first_issue;
        size_t issues{0};
    };
    ChkContext chk;
    MDBX_chk_callbacks_t cb{};
    cb.issue = [](MDBX_chk_context_t *c, const char *object,
                  uint64_t entry_number, const char *issue,
                  const char *extra_fmt, va_list extra_args) {
        auto *self = reinterpret_cast<ChkContext *>(c);
        ++self->issues;
        if (!self->first_issue.empty()) {
            return;
        }
        std::string msg;
        if (object) {
            msg += object;
            if (entry_number != UINT64_MAX) {
                msg += " #" + std::to_string(entry_number);
            }
            if (issue) {
                msg += ": ";
                msg += issue;
            }
        } else if (issue) {
            msg += issue;
        }
        if (extra_fmt) {
            char buf[256];
            va_list args_copy;
            va_copy(args_copy, extra_args);
            const int n =
                std::vsnprintf(buf, sizeof(buf), extra_fmt, args_copy);
            va_end(args_copy);
            if (n > 0) {
                if (!msg.empty()) {
                    msg += " (";
                    msg += buf;
                    msg += ")";
                } else {
                    msg = buf;
                }
            }
        }
        self->first_issue = std::move(msg);
    };
    cb.check_break = [](MDBX_chk_context_t *c) -> bool {
        return reinterpret_cast<ChkContext *>(c)->issues != 0;
    };

    const int rc = mdbx_env_chk(env, &cb, &chk.base, MDBX_CHK_DEFAULTS,
                                MDBX_chk_error, 0);
    if (chk.issues != 0 || chk.base.result.total_problems != 0) {
        throw UtxoTreeStoreError(
            "utxo tree store in " + dir_name +
            " failed structural check after unclean shutdown" +
            (chk.first_issue.empty() ? "" : ": " + chk.first_issue));
    }
    if (rc != MDBX_SUCCESS) {
        ThrowMdbx(rc, "structural check of " + dir_name +
                          " after unclean shutdown");
    }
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

struct UtxoTreeStore::Views {
    std::mutex mutex;
    // Generations that have ended and still keep their view, oldest first.
    std::vector<Generation *> ended;
    // Generations alive whose view a flush let go of.
    size_t dropped_held{0};
    // The number the next generation gets.
    uint64_t next_number{0};
};

struct UtxoTreeStore::Generation {
    explicit Generation(std::shared_ptr<Views> views_in)
        : views(std::move(views_in)), number(views->next_number++) {}
    ~Generation() {
        std::lock_guard<std::mutex> lock(views->mutex);
        std::erase(views->ended, this);
        if (txn) {
            mdbx_txn_abort(txn);
        }
        if (dropped.load(std::memory_order_relaxed)) {
            --views->dropped_held;
        }
    }
    Generation(const Generation &) = delete;
    Generation &operator=(const Generation &) = delete;

    const std::shared_ptr<Views> views;
    // Generations are numbered in order, one per flush that deletes nodes.
    const uint64_t number;
    // The nodes as they were when the generation ended; nullptr while it
    // lasts, and once it is let go of. Guarded by views->mutex.
    MDBX_txn *txn{nullptr};
    std::atomic<bool> dropped{false};
};

struct UtxoTreeStore::HeldView {
    std::shared_ptr<Generation> generation;
    std::shared_ptr<Generation> previous;
};

UtxoTreeStore::UtxoTreeStore(const std::filesystem::path &dir,
                             const Hash &chain_id)
    : m_views(std::make_shared<Views>()),
      m_generation(std::make_shared<Generation>(m_views)) {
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
    m_checked_on_open = false;

    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        throw UtxoTreeStoreError("utxo tree store: cannot create " + dir_name +
                                 ": " + ec.message());
    }

    // libmdbx truncates mdbx.lck to 0 bytes on a clean close (lck_destroy) and
    // leaves it non-empty while open or after an unclean shutdown. Probe it
    // before mdbx_env_open() reinitializes the lock region.
    const std::filesystem::path lck_path = dir / "mdbx.lck";
    const std::filesystem::path dat_path = dir / "mdbx.dat";
    std::error_code probe_ec;
    const bool has_dat = std::filesystem::exists(dat_path, probe_ec);
    const auto lck_size =
        has_dat ? std::filesystem::file_size(lck_path, probe_ec) : 0;
    const bool unclean_shutdown = has_dat && !probe_ec && lck_size > 0;

    Check(mdbx_env_create(&m_env), "mdbx_env_create");
    Check(mdbx_env_set_maxreaders(m_env, 256), "mdbx_env_set_maxreaders");
    Check(mdbx_env_set_maxdbs(m_env, 4), "mdbx_env_set_maxdbs");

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

    // Every commit is synchronous: the store is only written by flushes,
    // and a flush is durable when it returns.
    const MDBX_env_flags_t env_flags = static_cast<MDBX_env_flags_t>(
        MDBX_SYNC_DURABLE | MDBX_LIFORECLAIM | MDBX_NOSTICKYTHREADS |
        MDBX_NOMEMINIT);
#ifdef _WIN32
    const int open_rc = mdbx_env_openW(m_env, dir.c_str(), env_flags, 0600);
#else
    const int open_rc = mdbx_env_open(m_env, dir.c_str(), env_flags, 0600);
#endif
    if (open_rc != MDBX_SUCCESS) {
        ThrowMdbx(open_rc, "open " + dir_name);
    }

    if (unclean_shutdown) {
        m_checked_on_open = true;
        try {
            CheckStructure(m_env, dir_name);
        } catch (...) {
            // Closing cleanly truncates mdbx.lck to 0 bytes, which would mask
            // the unclean-shutdown state on a retry against the same damaged
            // store. Restore mdbx.lck to non-empty so retries keep checking.
            Close();
            std::error_code restore_ec;
            std::filesystem::resize_file(lck_path, lck_size, restore_ec);
            throw;
        }
    }

    struct Table {
        const char *name;
        uint32_t *dbi;
    };
    const Table tables[] = {
        {NODES, &m_nodes},
        {BLOCK_STATES, &m_block_states},
        {META, &m_meta},
    };

    MDBX_txn *txn = nullptr;
    Check(mdbx_txn_begin(m_env, nullptr, MDBX_TXN_READWRITE, &txn),
          "begin open transaction");
    try {
        // Either no table exists (a new store, created here in one
        // transaction) or all of them do. Table handles opened here stay
        // valid once the transaction commits.
        size_t found_count = 0;
        for (const Table &table : tables) {
            bool found = false;
            *table.dbi = OpenTable(txn, table.name, false, found);
            found_count += found ? 1 : 0;
        }

        std::array<uint8_t, META_SIZE> expected_meta;
        std::memcpy(expected_meta.data(), META_MAGIC, sizeof(META_MAGIC));
        PutLE32(expected_meta.data() + sizeof(META_MAGIC), SCHEMA_VERSION);
        std::memcpy(expected_meta.data() + sizeof(META_MAGIC) + 4,
                    chain_id.data(), HASH_SIZE);

        if (found_count == 0) {
            for (const Table &table : tables) {
                bool found = false;
                *table.dbi = OpenTable(txn, table.name, true, found);
            }
            Put(txn, m_meta, KeyVal(META_KEY),
                Val(expected_meta.data(), expected_meta.size()), "write meta");
        } else {
            MDBX_val meta;
            // Every schema so far keeps this record in this layout; a store
            // of another layout need not have this layout's tables.
            if (!m_meta || !Get(txn, m_meta, KeyVal(META_KEY), meta,
                                "read meta") ||
                meta.iov_len != META_SIZE ||
                std::memcmp(Bytes(meta), META_MAGIC, sizeof(META_MAGIC)) !=
                    0) {
                throw UtxoTreeStoreError(
                    "utxo tree store in " + dir_name +
                    " was written by another version of this program and "
                    "cannot be read by this one");
            }
            // A store of another chain is never this node's to remove,
            // whatever its schema.
            if (std::memcmp(Bytes(meta) + sizeof(META_MAGIC) + 4,
                            chain_id.data(), HASH_SIZE) != 0) {
                throw UtxoTreeStoreError("utxo tree store in " + dir_name +
                                         " belongs to a different chain");
            }
            const uint32_t schema = GetLE32(Bytes(meta) + sizeof(META_MAGIC));
            if (schema > SCHEMA_VERSION) {
                throw UtxoTreeStoreError(
                    "utxo tree store in " + dir_name +
                    " was written by a newer version of this program (schema " +
                    std::to_string(schema) + "; this version reads schema " +
                    std::to_string(SCHEMA_VERSION) +
                    " and older) and is left as it is");
            }
            if (schema < SCHEMA_VERSION) {
                // An older format holds nothing the node cannot derive again
                // from its blocks: it is removed, and the store starts empty.
                mdbx_txn_abort(txn);
                txn = nullptr;
                Close();
                std::filesystem::remove_all(dir, ec);
                if (ec) {
                    throw UtxoTreeStoreError(
                        "utxo tree store in " + dir_name + " has schema " +
                        std::to_string(schema) +
                        " and cannot be removed: " + ec.message());
                }
                Open(dir, chain_id);
                m_replaced_schema = schema;
                return;
            }
            if (found_count != std::size(tables)) {
                throw UtxoTreeStoreError(
                    "utxo tree store in " + dir_name +
                    " is corrupt: some of its tables are missing");
            }
        }
    } catch (...) {
        if (txn) {
            mdbx_txn_abort(txn);
        }
        throw;
    }
    Check(mdbx_txn_commit(txn), "commit open transaction");
}

void UtxoTreeStore::Close() noexcept {
    for (MDBX_txn *txn : m_read_txn_pool) {
        mdbx_txn_abort(txn);
    }
    m_read_txn_pool.clear();
    {
        // A hold may outlive the store: its views end with the environment.
        std::lock_guard<std::mutex> lock(m_views->mutex);
        for (Generation *generation : m_views->ended) {
            mdbx_txn_abort(generation->txn);
            generation->txn = nullptr;
        }
        m_views->ended.clear();
    }
    if (m_env) {
        mdbx_env_close_ex(m_env, false);
        m_env = nullptr;
    }
}

MDBX_txn *UtxoTreeStore::AcquireReadTxn() const {
    MDBX_txn *txn = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_read_txn_mutex);
        if (!m_read_txn_pool.empty()) {
            txn = m_read_txn_pool.back();
            m_read_txn_pool.pop_back();
        }
    }
    if (txn) {
        const int rc = mdbx_txn_renew(txn);
        if (rc == MDBX_SUCCESS) {
            return txn;
        }
        mdbx_txn_abort(txn);
        ThrowMdbx(rc, "renew read transaction");
    }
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
    MDBX_val value;
    const auto record = [&] {
        const auto body =
            Opened(NODES, Val(hash), value);
        return std::vector<uint8_t>(body.begin(), body.end());
    };
    {
        ReadTxn read(*this);
        if (Get(read.get(), m_nodes, Val(hash), value, "read node")) {
            return record();
        }
    }
    // A tree from before the last flush may name a node that flush deleted,
    // and a held tree one that an earlier flush deleted. Newest view first.
    std::lock_guard<std::mutex> lock(m_views->mutex);
    for (auto it = m_views->ended.rbegin(); it != m_views->ended.rend(); ++it) {
        if (Get((*it)->txn, m_nodes, Val(hash), value, "read node")) {
            return record();
        }
    }
    return std::nullopt;
}

std::shared_ptr<const void> UtxoTreeStore::Hold() const {
    auto held = std::make_shared<HeldView>();
    std::lock_guard<std::mutex> lock(m_views->mutex);
    held->generation = m_generation;
    held->previous = m_previous;
    return held;
}

bool UtxoTreeStore::IsHoldDropped(
    const std::shared_ptr<const void> &hold) noexcept {
    if (!hold) {
        return false;
    }
    const auto *held = static_cast<const HeldView *>(hold.get());
    return (held->generation &&
            held->generation->dropped.load(std::memory_order_acquire)) ||
           (held->previous &&
            held->previous->dropped.load(std::memory_order_acquire));
}

bool UtxoTreeStore::DroppedHeldView() const {
    std::lock_guard<std::mutex> lock(m_views->mutex);
    return m_views->dropped_held != 0;
}

std::optional<Hash> UtxoTreeStore::FlushedBlock() const {
    ReadTxn read(*this);
    MDBX_val value;
    if (!Get(read.get(), m_meta, KeyVal(FLUSHED_KEY), value,
             "read flushed block")) {
        return std::nullopt;
    }
    const auto body = Opened(META, KeyVal(FLUSHED_KEY), value);
    if (body.size() != HASH_SIZE) {
        ThrowCorrupt("the flushed block record has a bad size");
    }
    return HashAt(body.data());
}

std::optional<UtxoTreeBlockState>
UtxoTreeStore::ReadBlockState(const Hash &block) const {
    ReadTxn read(*this);
    MDBX_val value;
    if (!Get(read.get(), m_block_states, Val(block), value,
             "read block state")) {
        return std::nullopt;
    }
    const auto body = Opened(BLOCK_STATES, Val(block), value);
    if (body.size() < HEIGHT_SIZE) {
        ThrowCorrupt("the state of block " + HexStr(block) + " is truncated");
    }
    UtxoTreeBlockState out;
    out.height = GetLE64(body.data());
    out.state.assign(body.begin() + HEIGHT_SIZE, body.end());
    return out;
}

UtxoTreeStore::Flush::Flush(UtxoTreeStore &store)
    : m_store(store), m_lock(store.m_flush_mutex) {
    Check(mdbx_txn_begin(store.m_env, nullptr, MDBX_TXN_READWRITE, &m_txn),
          "begin flush");
    const int rc = mdbx_cursor_open(m_txn, store.m_nodes, &m_nodes);
    if (rc != MDBX_SUCCESS) {
        mdbx_txn_abort(m_txn);
        ThrowMdbx(rc, "open nodes");
    }
}

UtxoTreeStore::Flush::~Flush() {
    if (m_nodes) {
        mdbx_cursor_close(m_nodes);
    }
    if (m_txn) {
        mdbx_txn_abort(m_txn);
    }
}

void UtxoTreeStore::Flush::NextNodeKey(const Hash &hash) {
    if (!m_txn) {
        throw UtxoTreeStoreError("utxo tree store: the flush has ended");
    }
    if (m_last_key && !(*m_last_key < hash)) {
        throw UtxoTreeStoreError(
            "utxo tree store: node " + HexStr(hash) +
            " is flushed out of order, after " + HexStr(*m_last_key));
    }
    m_last_key = hash;
}

void UtxoTreeStore::Flush::PutNode(const Hash &hash,
                                   std::span<const uint8_t> record) {
    NextNodeKey(hash);
    const std::vector<uint8_t> sealed = Sealed(NODES, hash, record);
    MDBX_val key = Val(hash);
    MDBX_val value = Val(sealed);
    Check(mdbx_cursor_put(m_nodes, &key, &value, MDBX_UPSERT), "write node");
    ++m_puts;
    m_bytes += HASH_SIZE + sealed.size();
}

void UtxoTreeStore::Flush::DeleteNode(const Hash &hash) {
    NextNodeKey(hash);
    MDBX_val key = Val(hash);
    MDBX_val value;
    const int rc = mdbx_cursor_get(m_nodes, &key, &value, MDBX_SET);
    if (rc == MDBX_NOTFOUND) {
        ThrowCorrupt("node " + HexStr(hash) +
                     " left the tree but is not stored");
    }
    Check(rc, "find node");
    Check(mdbx_cursor_del(m_nodes, MDBX_CURRENT), "delete node");
    ++m_deletes;
}

void UtxoTreeStore::Flush::PutBlockState(const Hash &block, uint64_t height,
                                         std::span<const uint8_t> state) {
    if (!m_txn) {
        throw UtxoTreeStoreError("utxo tree store: the flush has ended");
    }
    std::vector<uint8_t> body(HEIGHT_SIZE + state.size());
    PutLE64(body.data(), height);
    std::copy(state.begin(), state.end(), body.begin() + HEIGHT_SIZE);
    Put(m_txn, m_store.m_block_states, Val(block),
        Val(Sealed(BLOCK_STATES, block, body)), "write block state");
}

void UtxoTreeStore::Flush::PruneBlockStates(uint64_t below_height) {
    if (!m_txn) {
        throw UtxoTreeStoreError("utxo tree store: the flush has ended");
    }
    // The table holds a record per recent block, a few thousand small rows,
    // so it is read whole rather than indexed by height.
    Cursor cursor(m_txn, m_store.m_block_states, "open block states");
    MDBX_val key;
    MDBX_val value;
    bool more = cursor.Get(key, value, MDBX_FIRST, "read block states");
    while (more) {
        if (key.iov_len != HASH_SIZE) {
            ThrowCorrupt("a block state record has a bad size");
        }
        const auto body = Opened(BLOCK_STATES, key, value);
        if (body.size() < HEIGHT_SIZE) {
            ThrowCorrupt("a block state record has a bad size");
        }
        if (GetLE64(body.data()) < below_height) {
            Check(mdbx_cursor_del(cursor.cursor, MDBX_CURRENT),
                  "delete block state");
        }
        more = cursor.Get(key, value, MDBX_NEXT, "read block states");
    }
}

void UtxoTreeStore::Flush::Commit(const Hash &block) {
    if (!m_txn) {
        throw UtxoTreeStoreError("utxo tree store: the flush has ended");
    }
    MDBX_val state;
    if (!Get(m_txn, m_store.m_block_states, Val(block), state,
             "read block state")) {
        throw UtxoTreeStoreError("utxo tree store: block " + HexStr(block) +
                                 " is flushed without its state");
    }
    Put(m_txn, m_store.m_meta, KeyVal(FLUSHED_KEY),
        Val(Sealed(META, SpanOf(KeyVal(FLUSHED_KEY)), block)),
        "write flushed block");
    mdbx_cursor_close(m_nodes);
    m_nodes = nullptr;

    // Trees handed out before this flush may still name the nodes it
    // deletes: keep the view they were read from. A read transaction begun
    // now sees the store as it is before this commit.
    MDBX_txn *before = nullptr;
    if (m_deletes != 0) {
        const int rc =
            mdbx_txn_begin(m_store.m_env, nullptr, MDBX_TXN_RDONLY, &before);
        if (rc != MDBX_SUCCESS) {
            ThrowMdbx(rc, "keep the view before the flush");
        }
    }
    // Publish the fallback before a reader can observe the deletions.
    // Allocate first so a successful commit cannot lose the previous view
    // if allocating the next generation fails.
    Views &views = *m_store.m_views;
    std::shared_ptr<Generation> next;
    if (before) {
        try {
            std::lock_guard<std::mutex> lock(views.mutex);
            views.ended.reserve(views.ended.size() + 1);
            next = std::make_shared<Generation>(m_store.m_views);
            m_store.m_generation->txn = before;
            views.ended.push_back(m_store.m_generation.get());
        } catch (...) {
            mdbx_txn_abort(before);
            throw;
        }
    }
    // A failed commit has already ended the transaction.
    MDBX_txn *ending = std::exchange(m_txn, nullptr);
    const int rc = mdbx_txn_commit(ending);
    if (rc != MDBX_SUCCESS) {
        if (before) {
            std::lock_guard<std::mutex> lock(views.mutex);
            std::erase(views.ended, m_store.m_generation.get());
            m_store.m_generation->txn = nullptr;
            --views.next_number;
            mdbx_txn_abort(before);
        }
        ThrowMdbx(rc, "commit flush");
    }
    if (before) {
        // Release the previous generation outside the lock. Its destructor
        // removes it from the list unless a reader still holds it.
        std::shared_ptr<Generation> released;
        std::unique_lock<std::mutex> lock(views.mutex);
        released = std::exchange(m_store.m_previous,
                                 std::exchange(m_store.m_generation, next));
        const uint64_t newest = m_store.m_previous->number;
        while (newest - views.ended.front()->number > MAX_HELD_VIEWS) {
            Generation *oldest = views.ended.front();
            views.ended.erase(views.ended.begin());
            mdbx_txn_abort(oldest->txn);
            oldest->txn = nullptr;
            oldest->dropped.store(true, std::memory_order_release);
            ++views.dropped_held;
        }
    }
}

uint64_t UtxoTreeStore::NodeCount() const {
    ReadTxn read(*this);
    return Entries(read.get(), m_nodes, "count nodes");
}

uint64_t UtxoTreeStore::BlockStateCount() const {
    ReadTxn read(*this);
    return Entries(read.get(), m_block_states, "count block states");
}

void UtxoTreeStore::ForEachNode(
    const std::function<void(const Hash &hash,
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
        fn(hash, Opened(NODES, key, value));
        more = cursor.Get(key, value, MDBX_NEXT, "read nodes");
    }
}

} // namespace lotus::v2
