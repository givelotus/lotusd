// Copyright (c) 2012-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dbwrapper.h>

#include <leveldb/db.h>
#include <mdbx.h>
#include <mdbx_batch.h>
#include <mdbx_bounds.h>
#include <uint256.h>

#include <test/util/random.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <fstream>
#include <thread>

#include <memory>
#include <optional>

struct CDBWrapperTestAccess {
    static MDBX_env *Env(CDBWrapper &db) { return db.m_env; }
};

// Test if a string consists entirely of null characters
static bool is_null_key(const std::vector<uint8_t> &key) {
    bool isnull = true;

    for (unsigned int i = 0; i < key.size(); i++) {
        isnull &= (key[i] == '\x00');
    }

    return isnull;
}

BOOST_FIXTURE_TEST_SUITE(dbwrapper_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(root_page_must_fit_the_backed_mapping) {
    BOOST_CHECK(mdbx_page_backed(4096, 4096, 8192, 16384));
    BOOST_CHECK(!mdbx_page_backed(4096, 4096, 8191, 16384));
    BOOST_CHECK(!mdbx_page_backed(8192, 4096, 8192, 16384));
    BOOST_CHECK(!mdbx_page_backed(0, 4096, 0, 16384));
}

BOOST_AUTO_TEST_CASE(duplicate_prefix_requires_twelve_declared_bytes) {
    CDBWrapper db({.path = m_args.GetDataDirBase() / "dup_prefix",
                   .cache_bytes = 1 << 20, .memory_only = true});
    MDBX_txn *txn = nullptr;
    BOOST_REQUIRE_EQUAL(mdbx_txn_begin(CDBWrapperTestAccess::Env(db), nullptr,
                                       MDBX_TXN_READWRITE, &txn), MDBX_SUCCESS);
    MDBX_dbi dbi;
    BOOST_REQUIRE_EQUAL(mdbx_dbi_open(txn, nullptr, MDBX_DB_DEFAULTS, &dbi),
                        MDBX_SUCCESS);
    const uint8_t data[12]{};
    const MDBX_batch_dup_op op{data, 1, data, 11, 2};
    BOOST_CHECK_EQUAL(mdbx_batch_dup_apply(txn, dbi, &op, 1), MDBX_EINVAL);
    mdbx_txn_abort(txn);
}

BOOST_AUTO_TEST_CASE(dbwrapper_durability_policy) {
    const auto path = m_args.GetDataDirBase() / "bounded_sync";
    {
        CDBWrapper db({.path = path, .cache_bytes = 1 << 20,
                       .memory_only = false, .wipe_data = true,
                       .obfuscate = false});
        MDBX_env *env = CDBWrapperTestAccess::Env(db);
        unsigned flags = 0;
        size_t sync_bytes = 0;
        unsigned sync_period = 0;
        BOOST_REQUIRE_EQUAL(mdbx_env_get_flags(env, &flags), MDBX_SUCCESS);
        BOOST_CHECK_EQUAL(flags & MDBX_WRITEMAP, 0U);
        BOOST_CHECK_NE(flags & MDBX_SAFE_NOSYNC, 0U);
        BOOST_CHECK_NE(flags & MDBX_NOMETASYNC, 0U);
        BOOST_REQUIRE_EQUAL(mdbx_env_get_syncbytes(env, &sync_bytes), MDBX_SUCCESS);
        BOOST_REQUIRE_EQUAL(mdbx_env_get_syncperiod(env, &sync_period), MDBX_SUCCESS);
        BOOST_CHECK_EQUAL(sync_bytes, 16U << 20);
        BOOST_CHECK_EQUAL(sync_period, 1U << 16);
        db.Write(uint8_t{'d'}, uint64_t{123});
        db.Write(uint8_t{'s'}, uint64_t{456}, true);
        MDBX_envinfo info{};
        BOOST_REQUIRE_EQUAL(mdbx_env_info_ex(env, nullptr, &info, sizeof(info)),
                            MDBX_SUCCESS);
        BOOST_CHECK_EQUAL(info.mi_unsync_volume, 0U);
    }
    CDBWrapper reopened({.path = path, .cache_bytes = 1 << 20,
                         .memory_only = false, .wipe_data = false,
                         .obfuscate = false});
    uint64_t value = 0;
    BOOST_REQUIRE(reopened.Read(uint8_t{'d'}, value));
    BOOST_CHECK_EQUAL(value, 123U);
}

BOOST_AUTO_TEST_CASE(dbwrapper) {
    // Perform tests both obfuscated and non-obfuscated.
    for (const bool obfuscate : {false, true}) {
        fs::path ph =
            m_args.GetDataDirBase() / (obfuscate ? "dbwrapper_obfuscate_true"
                                                 : "dbwrapper_obfuscate_false");
        CDBWrapper dbw({.path = ph,
                        .cache_bytes = 1 << 20,
                        .memory_only = true,
                        .wipe_data = false,
                        .obfuscate = obfuscate});
        uint8_t key{'k'};
        uint256 in = m_rng.rand256();
        uint256 res;

        // Ensure that we're doing real obfuscation when obfuscate=true
        BOOST_CHECK(obfuscate !=
                    is_null_key(dbwrapper_private::GetObfuscateKey(dbw)));

        dbw.Write(key, in);
        BOOST_CHECK(dbw.Read(key, res));
        BOOST_CHECK_EQUAL(res.ToString(), in.ToString());
    }
}

BOOST_AUTO_TEST_CASE(dbwrapper_basic_data) {
    // Perform tests both obfuscated and non-obfuscated.
    for (bool obfuscate : {false, true}) {
        fs::path ph = m_args.GetDataDirBase() /
                      (obfuscate ? "dbwrapper_1_obfuscate_true"
                                 : "dbwrapper_1_obfuscate_false");
        CDBWrapper dbw({.path = ph,
                        .cache_bytes = 1 << 20,
                        .memory_only = false,
                        .wipe_data = true,
                        .obfuscate = obfuscate});

        uint256 res;
        uint32_t res_uint_32;
        bool res_bool;

        // Ensure that we're doing real obfuscation when obfuscate=true
        BOOST_CHECK(obfuscate !=
                    is_null_key(dbwrapper_private::GetObfuscateKey(dbw)));

        // Simulate block raw data - "b + block hash"
        std::string key_block = "b" + m_rng.rand256().ToString();

        uint256 in_block = m_rng.rand256();
        dbw.Write(key_block, in_block);
        BOOST_CHECK(dbw.Read(key_block, res));
        BOOST_CHECK_EQUAL(res.ToString(), in_block.ToString());

        // Simulate file raw data - "f + file_number"
        std::string key_file = strprintf("f%04x", m_rng.rand32());

        uint256 in_file_info = m_rng.rand256();
        dbw.Write(key_file, in_file_info);
        BOOST_CHECK(dbw.Read(key_file, res));
        BOOST_CHECK_EQUAL(res.ToString(), in_file_info.ToString());

        // Simulate transaction raw data - "t + transaction hash"
        std::string key_transaction = "t" + m_rng.rand256().ToString();

        uint256 in_transaction = m_rng.rand256();
        dbw.Write(key_transaction, in_transaction);
        BOOST_CHECK(dbw.Read(key_transaction, res));
        BOOST_CHECK_EQUAL(res.ToString(), in_transaction.ToString());

        // Simulate UTXO raw data - "c + transaction hash"
        std::string key_utxo = "c" + m_rng.rand256().ToString();

        uint256 in_utxo = m_rng.rand256();
        dbw.Write(key_utxo, in_utxo);
        BOOST_CHECK(dbw.Read(key_utxo, res));
        BOOST_CHECK_EQUAL(res.ToString(), in_utxo.ToString());

        // Simulate last block file number - "l"
        uint8_t key_last_blockfile_number{'l'};
        uint32_t lastblockfilenumber = m_rng.rand32();
        dbw.Write(key_last_blockfile_number, lastblockfilenumber);
        BOOST_CHECK(dbw.Read(key_last_blockfile_number, res_uint_32));
        BOOST_CHECK_EQUAL(lastblockfilenumber, res_uint_32);

        // Simulate Is Reindexing - "R"
        uint8_t key_IsReindexing{'R'};
        bool isInReindexing = m_rng.randbool();
        dbw.Write(key_IsReindexing, isInReindexing);
        BOOST_CHECK(dbw.Read(key_IsReindexing, res_bool));
        BOOST_CHECK_EQUAL(isInReindexing, res_bool);

        // Simulate last block hash up to which UXTO covers - 'B'
        uint8_t key_lastblockhash_uxto{'B'};
        uint256 lastblock_hash = m_rng.rand256();
        dbw.Write(key_lastblockhash_uxto, lastblock_hash);
        BOOST_CHECK(dbw.Read(key_lastblockhash_uxto, res));
        BOOST_CHECK_EQUAL(lastblock_hash, res);

        // Simulate file raw data - "F + filename_number + filename"
        std::string file_option_tag = "F";
        uint8_t filename_length = m_rng.randbits(8);
        std::string filename = "randomfilename";
        std::string key_file_option =
            strprintf("%s%01x%s", file_option_tag, filename_length, filename);

        bool in_file_bool = m_rng.randbool();
        dbw.Write(key_file_option, in_file_bool);
        BOOST_CHECK(dbw.Read(key_file_option, res_bool));
        BOOST_CHECK_EQUAL(res_bool, in_file_bool);
    }
}

// Test batch operations
BOOST_AUTO_TEST_CASE(dbwrapper_batch) {
    // Perform tests both obfuscated and non-obfuscated.
    for (const bool obfuscate : {false, true}) {
        fs::path ph = m_args.GetDataDirBase() /
                      (obfuscate ? "dbwrapper_batch_obfuscate_true"
                                 : "dbwrapper_batch_obfuscate_false");
        CDBWrapper dbw({.path = ph,
                        .cache_bytes = 1 << 20,
                        .memory_only = true,
                        .wipe_data = false,
                        .obfuscate = obfuscate});

        uint8_t key{'i'};
        uint256 in = m_rng.rand256();
        uint8_t key2{'j'};
        uint256 in2 = m_rng.rand256();
        uint8_t key3{'k'};
        uint256 in3 = m_rng.rand256();

        uint256 res;
        CDBBatch batch(dbw);

        batch.Write(key, in);
        batch.Write(key2, in2);
        batch.Write(key3, in3);

        // Remove key3 before it's even been written
        batch.Erase(key3);

        dbw.WriteBatch(batch);

        BOOST_CHECK(dbw.Read(key, res));
        BOOST_CHECK_EQUAL(res.ToString(), in.ToString());
        BOOST_CHECK(dbw.Read(key2, res));
        BOOST_CHECK_EQUAL(res.ToString(), in2.ToString());

        // key3 should've never been written
        BOOST_CHECK(dbw.Read(key3, res) == false);
    }
}

BOOST_AUTO_TEST_CASE(dbwrapper_iterator) {
    // Perform tests both obfuscated and non-obfuscated.
    for (const bool obfuscate : {false, true}) {
        fs::path ph = m_args.GetDataDirBase() /
                      (obfuscate ? "dbwrapper_iterator_obfuscate_true"
                                 : "dbwrapper_iterator_obfuscate_false");
        CDBWrapper dbw({.path = ph,
                        .cache_bytes = 1 << 20,
                        .memory_only = true,
                        .wipe_data = false,
                        .obfuscate = obfuscate});

        // The two keys are intentionally chosen for ordering
        uint8_t key{'j'};
        uint256 in = m_rng.rand256();
        dbw.Write(key, in);
        uint8_t key2{'k'};
        uint256 in2 = m_rng.rand256();
        dbw.Write(key2, in2);

        std::unique_ptr<CDBIterator> it(
            const_cast<CDBWrapper &>(dbw).NewIterator());

        // Be sure to seek past the obfuscation key (if it exists)
        it->Seek(key);

        uint8_t key_res;
        uint256 val_res;

        BOOST_REQUIRE(it->GetKey(key_res));
        BOOST_REQUIRE(it->GetValue(val_res));
        BOOST_CHECK_EQUAL(key_res, key);
        BOOST_CHECK_EQUAL(val_res.ToString(), in.ToString());

        it->Next();

        BOOST_REQUIRE(it->GetKey(key_res));
        BOOST_REQUIRE(it->GetValue(val_res));
        BOOST_CHECK_EQUAL(key_res, key2);
        BOOST_CHECK_EQUAL(val_res.ToString(), in2.ToString());

        it->Next();
        BOOST_CHECK_EQUAL(it->Valid(), false);
    }
}

// Test that we do not obfuscation if there is existing data.
BOOST_AUTO_TEST_CASE(existing_data_no_obfuscate) {
    // We're going to share this fs::path between two wrappers
    fs::path ph = m_args.GetDataDirBase() / "existing_data_no_obfuscate";
    fs::create_directories(ph);

    // Set up a non-obfuscated wrapper to write some initial data.
    std::unique_ptr<CDBWrapper> dbw =
        std::make_unique<CDBWrapper>(DBParams{.path = ph,
                                              .cache_bytes = 1 << 10,
                                              .memory_only = false,
                                              .wipe_data = false,
                                              .obfuscate = false});
    uint8_t key{'k'};
    uint256 in = m_rng.rand256();
    uint256 res;

    dbw->Write(key, in);
    BOOST_CHECK(dbw->Read(key, res));
    BOOST_CHECK_EQUAL(res.ToString(), in.ToString());

    // Call the destructor to free leveldb LOCK
    dbw.reset();

    // Now, set up another wrapper that wants to obfuscate the same directory
    CDBWrapper odbw({.path = ph,
                     .cache_bytes = 1 << 10,
                     .memory_only = false,
                     .wipe_data = false,
                     .obfuscate = true});

    // Check that the key/val we wrote with unobfuscated wrapper exists and
    // is readable.
    uint256 res2;
    BOOST_CHECK(odbw.Read(key, res2));
    BOOST_CHECK_EQUAL(res2.ToString(), in.ToString());

    // There should be existing data
    BOOST_CHECK(!odbw.IsEmpty());
    // The key should be an empty string
    BOOST_CHECK(is_null_key(dbwrapper_private::GetObfuscateKey(odbw)));

    uint256 in2 = m_rng.rand256();
    uint256 res3;

    // Check that we can write successfully
    odbw.Write(key, in2);
    BOOST_CHECK(odbw.Read(key, res3));
    BOOST_CHECK_EQUAL(res3.ToString(), in2.ToString());
}

// Ensure that we start obfuscating during a reindex.
BOOST_AUTO_TEST_CASE(existing_data_reindex) {
    // We're going to share this fs::path between two wrappers
    fs::path ph = m_args.GetDataDirBase() / "existing_data_reindex";
    fs::create_directories(ph);

    // Set up a non-obfuscated wrapper to write some initial data.
    std::unique_ptr<CDBWrapper> dbw =
        std::make_unique<CDBWrapper>(DBParams{.path = ph,
                                              .cache_bytes = 1 << 10,
                                              .memory_only = false,
                                              .wipe_data = false,
                                              .obfuscate = false});
    uint8_t key{'k'};
    uint256 in = m_rng.rand256();
    uint256 res;

    dbw->Write(key, in);
    BOOST_CHECK(dbw->Read(key, res));
    BOOST_CHECK_EQUAL(res.ToString(), in.ToString());

    // Call the destructor to free leveldb LOCK
    dbw.reset();

    // Simulate a -reindex by wiping the existing data store
    CDBWrapper odbw({.path = ph,
                     .cache_bytes = 1 << 10,
                     .memory_only = false,
                     .wipe_data = true,
                     .obfuscate = true});

    // Check that the key/val we wrote with unobfuscated wrapper doesn't exist
    uint256 res2;
    BOOST_CHECK(!odbw.Read(key, res2));
    BOOST_CHECK(!is_null_key(dbwrapper_private::GetObfuscateKey(odbw)));

    uint256 in2 = m_rng.rand256();
    uint256 res3;

    // Check that we can write successfully
    odbw.Write(key, in2);
    BOOST_CHECK(odbw.Read(key, res3));
    BOOST_CHECK_EQUAL(res3.ToString(), in2.ToString());
}

BOOST_AUTO_TEST_CASE(iterator_ordering) {
    fs::path ph = m_args.GetDataDirBase() / "iterator_ordering";
    CDBWrapper dbw({.path = ph,
                    .cache_bytes = 1 << 20,
                    .memory_only = true,
                    .wipe_data = false,
                    .obfuscate = false});
    for (int x = 0x00; x < 256; ++x) {
        uint8_t key = x;
        uint32_t value = x * x;
        if (!(x & 1)) {
            dbw.Write(key, value);
        }
    }

    // Check that creating an iterator creates a snapshot
    std::unique_ptr<CDBIterator> it(
        const_cast<CDBWrapper &>(dbw).NewIterator());

    for (unsigned int x = 0x00; x < 256; ++x) {
        uint8_t key = x;
        uint32_t value = x * x;
        if (x & 1) {
            dbw.Write(key, value);
        }
    }

    for (const int seek_start : {0x00, 0x80}) {
        it->Seek((uint8_t)seek_start);
        for (unsigned int x = seek_start; x < 255; ++x) {
            uint8_t key;
            uint32_t value;
            BOOST_CHECK(it->Valid());
            // Avoid spurious errors about invalid iterator's  key and value in
            // case of failure
            if (!it->Valid()) {
                break;
            }
            BOOST_CHECK(it->GetKey(key));
            if (x & 1) {
                BOOST_CHECK_EQUAL(key, x + 1);
                continue;
            }
            BOOST_CHECK(it->GetValue(value));
            BOOST_CHECK_EQUAL(key, x);
            BOOST_CHECK_EQUAL(value, x * x);
            it->Next();
        }
        BOOST_CHECK(!it->Valid());
    }
}

struct StringContentsSerializer {
    // Used to make two serialized objects the same while letting them have
    // different lengths. This is a terrible idea.
    std::string str;
    StringContentsSerializer() = default;
    explicit StringContentsSerializer(const std::string &inp) : str(inp) {}

    StringContentsSerializer &operator+=(const std::string &s) {
        str += s;
        return *this;
    }
    StringContentsSerializer &operator+=(const StringContentsSerializer &s) {
        return *this += s.str;
    }

    template <typename Stream> void Serialize(Stream &s) const {
        for (size_t i = 0; i < str.size(); i++) {
            s << uint8_t(str[i]);
        }
    }

    template <typename Stream> void Unserialize(Stream &s) {
        str.clear();
        uint8_t c{0};
        while (true) {
            try {
                s >> c;
                str.push_back(c);
            } catch (const std::ios_base::failure &) {
                break;
            }
        }
    }
};

BOOST_AUTO_TEST_CASE(iterator_string_ordering) {
    char buf[10];

    fs::path ph = m_args.GetDataDirBase() / "iterator_string_ordering";
    CDBWrapper dbw({.path = ph,
                    .cache_bytes = 1 << 20,
                    .memory_only = true,
                    .wipe_data = false,
                    .obfuscate = false});
    for (int x = 0x00; x < 10; ++x) {
        for (int y = 0; y < 10; y++) {
            snprintf(buf, sizeof(buf), "%d", x);
            StringContentsSerializer key(buf);
            for (int z = 0; z < y; z++) {
                key += key;
            }
            uint32_t value = x * x;
            dbw.Write(key, value);
        }
    }

    std::unique_ptr<CDBIterator> it(
        const_cast<CDBWrapper &>(dbw).NewIterator());
    for (const int seek_start : {0, 5}) {
        snprintf(buf, sizeof(buf), "%d", seek_start);
        StringContentsSerializer seek_key(buf);
        it->Seek(seek_key);
        for (unsigned int x = seek_start; x < 10; ++x) {
            for (int y = 0; y < 10; y++) {
                snprintf(buf, sizeof(buf), "%d", x);
                std::string exp_key(buf);
                for (int z = 0; z < y; z++) {
                    exp_key += exp_key;
                }
                StringContentsSerializer key;
                uint32_t value;
                BOOST_CHECK(it->Valid());
                // Avoid spurious errors about invalid iterator's key and value
                // in case of failure
                if (!it->Valid()) {
                    break;
                }
                BOOST_CHECK(it->GetKey(key));
                BOOST_CHECK(it->GetValue(value));
                BOOST_CHECK_EQUAL(key.str, exp_key);
                BOOST_CHECK_EQUAL(value, x * x);
                it->Next();
            }
        }
        BOOST_CHECK(!it->Valid());
    }
}

BOOST_AUTO_TEST_CASE(unicodepath) {
    // Attempt to create a database with a UTF8 character in the path.
    // On Windows this test will fail if the directory is created using
    // the ANSI CreateDirectoryA call and the code page isn't UTF8.
    // It will succeed if created with CreateDirectoryW.
    fs::path ph = m_args.GetDataDirBase() / "test_runner_₿_🏃_20191128_104644";
    CDBWrapper dbw({.path = ph, .cache_bytes = 1 << 20});

    fs::path lockPath = ph / "LOCK";
    BOOST_CHECK(fs::exists(lockPath));
}

BOOST_AUTO_TEST_CASE(leveldb_to_mdbx_migration) {
    fs::path mig_path = m_args.GetDataDirBase() / "dbwrapper_leveldb_migration";
    fs::create_directories(mig_path);

    const uint8_t k1{'a'};
    const uint256 v1 = m_rng.rand256();
    const uint8_t k2{'b'};
    const uint256 v2 = m_rng.rand256();

    {
        leveldb::Options ldb_opts;
        ldb_opts.create_if_missing = true;
        leveldb::DB *ldb = nullptr;
        leveldb::Status status =
            leveldb::DB::Open(ldb_opts, fs::PathToString(mig_path), &ldb);
        BOOST_REQUIRE(status.ok());

        DataStream ssKey1{};
        ssKey1.reserve(DBWRAPPER_PREALLOC_KEY_SIZE);
        ssKey1 << k1;
        DataStream ssVal1{};
        ssVal1.reserve(DBWRAPPER_PREALLOC_VALUE_SIZE);
        ssVal1 << v1;
        BOOST_CHECK(
            ldb->Put(leveldb::WriteOptions(),
                     leveldb::Slice(
                         reinterpret_cast<const char *>(ssKey1.data()),
                         ssKey1.size()),
                     leveldb::Slice(
                         reinterpret_cast<const char *>(ssVal1.data()),
                         ssVal1.size()))
                .ok());

        DataStream ssKey2{};
        ssKey2.reserve(DBWRAPPER_PREALLOC_KEY_SIZE);
        ssKey2 << k2;
        DataStream ssVal2{};
        ssVal2.reserve(DBWRAPPER_PREALLOC_VALUE_SIZE);
        ssVal2 << v2;
        BOOST_CHECK(
            ldb->Put(leveldb::WriteOptions(),
                     leveldb::Slice(
                         reinterpret_cast<const char *>(ssKey2.data()),
                         ssKey2.size()),
                     leveldb::Slice(
                         reinterpret_cast<const char *>(ssVal2.data()),
                         ssVal2.size()))
                .ok());

        delete ldb;
        BOOST_CHECK(fs::exists(mig_path / "CURRENT"));
        BOOST_CHECK(!fs::exists(mig_path / "mdbx.dat"));
    }

    {
        // Opening with CDBWrapper automatically migrates the LevelDB database
        // in-place to libmdbx and archives legacy LevelDB files to leveldb.bak/.
        CDBWrapper mdb({.path = mig_path,
                        .cache_bytes = 1 << 20,
                        .memory_only = false,
                        .wipe_data = false,
                        .obfuscate = false});
        BOOST_CHECK(fs::exists(mig_path / "mdbx.dat"));
        BOOST_CHECK(!fs::exists(mig_path / "CURRENT"));
        BOOST_CHECK(fs::exists(mig_path / "leveldb.bak" / "CURRENT"));

        uint256 got1, got2;
        BOOST_CHECK(mdb.Read(k1, got1));
        BOOST_CHECK_EQUAL(got1, v1);
        BOOST_CHECK(mdb.Read(k2, got2));
        BOOST_CHECK_EQUAL(got2, v2);
    }
}

static constexpr int MIGRATION_TEST_ENTRIES{1000};

//! Write enough to a new LevelDB database that a migration has work to sync.
static void MakeLevelDBForMigration(const fs::path &path) {
    fs::create_directories(path);
    leveldb::Options options;
    options.create_if_missing = true;
    leveldb::DB *ldb{nullptr};
    BOOST_REQUIRE(leveldb::DB::Open(options, fs::PathToString(path), &ldb).ok());
    const auto as_slice = [](const DataStream &stream) {
        return leveldb::Slice{reinterpret_cast<const char *>(stream.data()),
                              stream.size()};
    };
    for (int i = 0; i < MIGRATION_TEST_ENTRIES; ++i) {
        DataStream key{};
        key << i;
        DataStream value{};
        value << i * 7;
        BOOST_REQUIRE(
            ldb->Put(leveldb::WriteOptions{}, as_slice(key), as_slice(value))
                .ok());
    }
    delete ldb;
}

static void CheckMigratedEntries(const CDBWrapper &db) {
    for (int i = 0; i < MIGRATION_TEST_ENTRIES; ++i) {
        int value{0};
        BOOST_REQUIRE(db.Read(i, value));
        BOOST_CHECK_EQUAL(value, i * 7);
    }
}

BOOST_AUTO_TEST_CASE(leveldb_migration_is_durable_before_leveldb_is_retired) {
    const fs::path path{m_args.GetDataDirBase() / "dbwrapper_migration_sync"};
    MakeLevelDBForMigration(path);
    std::optional<uint64_t> unsynced;
    bool current_present{false};
    dbwrapper_private::SetLevelDBRetireHookForTesting([&](uint64_t bytes) {
        unsynced = bytes;
        current_present = fs::exists(path / "CURRENT");
    });
    {
        CDBWrapper db({.path = path, .cache_bytes = 1 << 20});
        CheckMigratedEntries(db);
    }
    dbwrapper_private::SetLevelDBRetireHookForTesting(nullptr);
    BOOST_REQUIRE(unsynced.has_value());
    BOOST_CHECK_EQUAL(*unsynced, 0U);
    BOOST_CHECK(current_present);
    BOOST_CHECK(!fs::exists(path / "CURRENT"));
    BOOST_CHECK(fs::exists(path / "leveldb.bak" / "CURRENT"));
}

BOOST_AUTO_TEST_CASE(leveldb_migration_fails_if_leveldb_cannot_be_retired) {
    if (geteuid() == 0) {
        return; // Directory permissions do not bind root.
    }
    const fs::path path{m_args.GetDataDirBase() / "dbwrapper_migration_fail"};
    MakeLevelDBForMigration(path);
    // The next open must not start from this database while CURRENT would
    // still send a later open back to the old LevelDB contents.
    dbwrapper_private::SetLevelDBRetireHookForTesting([&](uint64_t) {
        std::error_code ec;
        fs::permissions(path, fs::perms::owner_read | fs::perms::owner_exec,
                        ec);
        BOOST_REQUIRE(!ec);
    });
    BOOST_CHECK_THROW(CDBWrapper({.path = path, .cache_bytes = 1 << 20}),
                      dbwrapper_error);
    dbwrapper_private::SetLevelDBRetireHookForTesting(nullptr);
    fs::permissions(path, fs::perms::owner_all);
    BOOST_CHECK(fs::exists(path / "CURRENT"));

    // The migration is repeated from the untouched LevelDB database.
    CDBWrapper db({.path = path, .cache_bytes = 1 << 20});
    CheckMigratedEntries(db);
    BOOST_CHECK(!fs::exists(path / "CURRENT"));
}

BOOST_AUTO_TEST_CASE(leveldb_migration_tidies_after_its_commit_point) {
    const fs::path path{m_args.GetDataDirBase() / "dbwrapper_migration_tidy"};
    MakeLevelDBForMigration(path);
    { CDBWrapper db({.path = path, .cache_bytes = 1 << 20}); }

    // As if a crash came between moving CURRENT and moving the other files.
    fs::path manifest;
    for (const auto &entry : fs::directory_iterator{path / "leveldb.bak"}) {
        if (fs::PathToString(entry.path().filename()).rfind("MANIFEST-", 0) == 0) {
            manifest = entry.path().filename();
        }
    }
    BOOST_REQUIRE(!manifest.empty());
    fs::rename(path / "leveldb.bak" / manifest, path / manifest);

    CDBWrapper db({.path = path, .cache_bytes = 1 << 20});
    CheckMigratedEntries(db);
    BOOST_CHECK(!fs::exists(path / manifest));
    BOOST_CHECK(fs::exists(path / "leveldb.bak" / manifest));
}

// A database is not judged by bytes of its file. The node once refused to
// start when bytes 150 to 177 of mdbx.dat were not zero, which is true of any
// database after 65,536 commits; such a database reopens and reads back.
BOOST_AUTO_TEST_CASE(reopens_after_many_commits) {
    const fs::path ph = m_args.GetDataDirBase() / "dbwrapper_many_commits";
    const uint32_t commits = 66'000;
    {
        CDBWrapper dbw({.path = ph,
                        .cache_bytes = 1 << 20,
                        .memory_only = false,
                        .wipe_data = true,
                        .obfuscate = false});
        for (uint32_t i = 0; i < commits; ++i) {
            dbw.Write(uint8_t{'c'}, i);
        }
    }
    {
        std::ifstream file(ph / "mdbx.dat", std::ios::binary);
        char head[200]{};
        BOOST_REQUIRE(file.read(head, sizeof(head)));
        BOOST_CHECK(std::any_of(head + 150, head + 178,
                                [](char byte) { return byte != 0; }));
    }
    CDBWrapper reopened({.path = ph,
                         .cache_bytes = 1 << 20,
                         .memory_only = false,
                         .wipe_data = false,
                         .obfuscate = false});
    uint32_t last = 0;
    BOOST_REQUIRE(reopened.Read(uint8_t{'c'}, last));
    BOOST_CHECK_EQUAL(last, commits - 1);
}

BOOST_AUTO_TEST_CASE(constructor_closes_env_on_failure) {
    const fs::path ph = m_args.GetDataDirBase() / "dbwrapper_ctor_fail";
    // Make mdbx.dat a directory so TryCreateDirectories(ph) and
    // mdbx_env_create() succeed, then mdbx_env_open() fails with EISDIR.
    fs::create_directories(ph / "mdbx.dat");

    BOOST_CHECK_THROW(
        CDBWrapper({.path = ph,
                    .cache_bytes = 1 << 20,
                    .memory_only = false,
                    .wipe_data = false,
                    .obfuscate = false}),
        dbwrapper_error);

    fs::remove_all(ph / "mdbx.dat");
    // Reopening the same path succeeds cleanly after failed open.
    CDBWrapper recovered({.path = ph,
                          .cache_bytes = 1 << 20,
                          .memory_only = false,
                          .wipe_data = true,
                          .obfuscate = false});
    recovered.Write(uint8_t{'k'}, uint32_t{42});
    uint32_t val = 0;
    BOOST_REQUIRE(recovered.Read(uint8_t{'k'}, val));
    BOOST_CHECK_EQUAL(val, 42U);
}

BOOST_AUTO_TEST_CASE(concurrent_pooled_read_renew_during_writes) {
    const fs::path ph = m_args.GetDataDirBase() / "dbwrapper_concurrent_renew";
    CDBWrapper dbw({.path = ph,
                    .cache_bytes = 1 << 20,
                    .memory_only = false,
                    .wipe_data = true,
                    .obfuscate = false});
    for (uint32_t i = 0; i < 64; ++i) {
        dbw.Write(i, i * 10);
    }

    std::atomic<bool> stop{false};
    std::atomic<bool> failed{false};
    std::vector<std::thread> readers;
    for (int t = 0; t < 4; ++t) {
        readers.emplace_back([&, t] {
            uint32_t key = static_cast<uint32_t>(t);
            while (!stop.load(std::memory_order_relaxed)) {
                uint32_t val = 0;
                if (!dbw.Read(key % 64, val) || val != (key % 64) * 10) {
                    failed.store(true, std::memory_order_relaxed);
                    break;
                }
                ++key;
            }
        });
    }
    // Write enough data to trigger page allocations and reader txn renewals.
    const std::vector<uint8_t> payload(4096, 0x5A);
    for (uint32_t i = 64; i < 256; ++i) {
        dbw.Write(i, payload);
    }
    stop.store(true, std::memory_order_relaxed);
    for (auto &th : readers) {
        th.join();
    }
    BOOST_CHECK(!failed.load());
}

BOOST_AUTO_TEST_SUITE_END()
