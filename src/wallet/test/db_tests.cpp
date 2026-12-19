// Copyright (c) 2018 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/bdb.h>

#include <util/fs.h>

#include <test/util/file_size_limit.h>
#include <test/util/setup_common.h>
#include <wallet/sqlite.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <memory>
#include <string>

BOOST_FIXTURE_TEST_SUITE(db_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(getwalletenv_file) {
    std::string test_name = "test_name.dat";
    const fs::path datadir = gArgs.GetDataDirNet();
    fs::path file_path = datadir / test_name;
    std::ofstream f{file_path};
    f.close();

    std::string filename;
    std::shared_ptr<BerkeleyEnvironment> env =
        GetWalletEnv(file_path, filename);
    BOOST_CHECK(filename == test_name);
    BOOST_CHECK(env->Directory() == datadir);
}

BOOST_AUTO_TEST_CASE(getwalletenv_directory) {
    std::string expected_name = "wallet.dat";
    const fs::path datadir = gArgs.GetDataDirNet();

    std::string filename;
    std::shared_ptr<BerkeleyEnvironment> env = GetWalletEnv(datadir, filename);
    BOOST_CHECK(filename == expected_name);
    BOOST_CHECK(env->Directory() == datadir);
}

BOOST_AUTO_TEST_CASE(getwalletenv_g_dbenvs_multiple) {
    fs::path datadir = gArgs.GetDataDirNet() / "1";
    fs::path datadir_2 = gArgs.GetDataDirNet() / "2";
    std::string filename;

    std::shared_ptr<BerkeleyEnvironment> env_1 =
        GetWalletEnv(datadir, filename);
    std::shared_ptr<BerkeleyEnvironment> env_2 =
        GetWalletEnv(datadir, filename);
    std::shared_ptr<BerkeleyEnvironment> env_3 =
        GetWalletEnv(datadir_2, filename);

    BOOST_CHECK(env_1 == env_2);
    BOOST_CHECK(env_2 != env_3);
}

BOOST_AUTO_TEST_CASE(getwalletenv_g_dbenvs_free_instance) {
    fs::path datadir = gArgs.GetDataDirNet() / "1";
    fs::path datadir_2 = gArgs.GetDataDirNet() / "2";
    std::string filename;

    std::shared_ptr<BerkeleyEnvironment> env_1_a =
        GetWalletEnv(datadir, filename);
    std::shared_ptr<BerkeleyEnvironment> env_2_a =
        GetWalletEnv(datadir_2, filename);
    env_1_a.reset();

    std::shared_ptr<BerkeleyEnvironment> env_1_b =
        GetWalletEnv(datadir, filename);
    std::shared_ptr<BerkeleyEnvironment> env_2_b =
        GetWalletEnv(datadir_2, filename);

    BOOST_CHECK(env_1_a != env_1_b);
    BOOST_CHECK(env_2_a == env_2_b);
}

#ifndef WIN32
// A backup that fails leaves no file at its destination that could be taken
// for a backup, and leaves alone a file that was there before.
BOOST_AUTO_TEST_CASE(sqlite_failed_backup_leaves_no_file) {
    const auto path = gArgs.GetDataDirNet() / "sqlite-large";
    DatabaseOptions options;
    options.require_create = true;
    DatabaseStatus status;
    bilingual_str error;
    auto db = MakeSQLiteDatabase(path, options, status, error);
    BOOST_REQUIRE_MESSAGE(db, error.original);
    {
        auto batch = db->MakeBatch();
        for (int i = 0; i < 200; ++i) {
            BOOST_REQUIRE(batch->Write(std::string("record") + std::to_string(i),
                                       std::string(1000, 'x')));
        }
    }
    const auto target = gArgs.GetDataDirNet() / "sqlite-short-backup";
    {
        // Room for a few pages, not for the database.
        FileSizeLimit limit(16 * 1024);
        BOOST_REQUIRE(limit.Active());
        BOOST_CHECK(!db->Backup(fs::PathToString(target)));
    }
    BOOST_CHECK(!fs::exists(target));
    BOOST_CHECK(!fs::exists(fs::PathFromString(fs::PathToString(target) +
                                               "-journal")));

    // A file that was there is not removed by a backup that fails.
    const auto existing = gArgs.GetDataDirNet() / "sqlite-existing";
    { std::ofstream(existing) << "not a database"; }
    BOOST_CHECK(!db->Backup(fs::PathToString(existing)));
    BOOST_CHECK(fs::exists(existing));
}
#endif

BOOST_AUTO_TEST_SUITE_END()
