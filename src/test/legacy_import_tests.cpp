// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/args.h>
#include <common/legacy_import.h>
#include <test/util/setup_common.h>
#include <util/fs.h>
#include <util/fs_helpers.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <string>
#include <sys/stat.h>

namespace {

void WriteTextFile(const fs::path &path, const std::string &contents) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    BOOST_REQUIRE(out.good());
    out << contents;
    out.close();
    BOOST_REQUIRE(out.good());
}

std::string ReadTextFile(const fs::path &path) {
    std::ifstream in(path, std::ios::binary);
    BOOST_REQUIRE(in.good());
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

#ifndef WIN32
ino_t GetInode(const fs::path &path) {
    struct stat st {};
    BOOST_REQUIRE_EQUAL(stat(fs::PathToString(path).c_str(), &st), 0);
    return st.st_ino;
}
#endif

void SetupImportArg(ArgsManager &args) {
    args.AddArg("-datadir=<dir>", "", ArgsManager::ALLOW_ANY,
                OptionsCategory::OPTIONS);
    args.AddArg("-blocksdir=<dir>", "", ArgsManager::ALLOW_ANY,
                OptionsCategory::OPTIONS);
    args.AddArg("-conf=<file>", "", ArgsManager::ALLOW_ANY,
                OptionsCategory::OPTIONS);
    args.AddArg("-importbitcoindatadir=<dir>", "", ArgsManager::ALLOW_ANY,
                OptionsCategory::OPTIONS);
    args.AddArg("-regtest", "", ArgsManager::ALLOW_ANY,
                OptionsCategory::CHAINPARAMS);
    args.AddArg("-testnet", "", ArgsManager::ALLOW_ANY,
                OptionsCategory::CHAINPARAMS);
    args.AddArg("-chain=<chain>", "", ArgsManager::ALLOW_ANY,
                OptionsCategory::CHAINPARAMS);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(legacy_import_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(default_datadir_and_conf_names) {
    BOOST_CHECK_EQUAL(std::string(BITCOIN_CONF_FILENAME), "ecashd.conf");
    BOOST_CHECK_EQUAL(std::string(LEGACY_BITCOIN_CONF_FILENAME),
                      "bitcoin.conf");

    const std::string default_dir = fs::PathToString(GetDefaultDataDir());
    const std::string legacy_dir = fs::PathToString(GetLegacyBitcoinDataDir());
#ifdef WIN32
    BOOST_CHECK(default_dir.ends_with("Ecashd"));
    BOOST_CHECK(legacy_dir.ends_with("Bitcoin"));
#elif defined(MAC_OSX)
    BOOST_CHECK(default_dir.ends_with("Library/Application Support/Ecashd"));
    BOOST_CHECK(legacy_dir.ends_with("Library/Application Support/Bitcoin"));
#else
    BOOST_CHECK(default_dir.ends_with("/.ecashd"));
    BOOST_CHECK(legacy_dir.ends_with("/.bitcoin"));
#endif
    BOOST_CHECK_NE(default_dir, legacy_dir);
}

BOOST_AUTO_TEST_CASE(parse_block_file_number) {
    BOOST_CHECK(common::ParseBlockFileNumber("blk00000.dat") == 0U);
    BOOST_CHECK(common::ParseBlockFileNumber("blk00001.dat") == 1U);
    BOOST_CHECK(common::ParseBlockFileNumber("blk12345.dat") == 12345U);
    BOOST_CHECK(common::ParseBlockFileNumber("blk99999.dat") == 99999U);

    BOOST_CHECK(!common::ParseBlockFileNumber("rev00000.dat").has_value());
    BOOST_CHECK(!common::ParseBlockFileNumber("blk0000.dat").has_value());
    BOOST_CHECK(!common::ParseBlockFileNumber("blk000000.dat").has_value());
    BOOST_CHECK(!common::ParseBlockFileNumber("blk0000a.dat").has_value());
    BOOST_CHECK(!common::ParseBlockFileNumber("BLK00000.dat").has_value());
    BOOST_CHECK(!common::ParseBlockFileNumber("blk00000.tmp").has_value());
    BOOST_CHECK(!common::ParseBlockFileNumber("xor.dat").has_value());
    BOOST_CHECK(!common::ParseBlockFileNumber("").has_value());
}

BOOST_AUTO_TEST_CASE(resolve_import_source_rules) {
    const fs::path base = m_args.GetDataDirNet() / "resolve_rules";
    const fs::path legacy_dir = base / "legacy";
    fs::create_directories(legacy_dir);

    auto parse = [](ArgsManager &args, std::vector<const char *> argv) {
        std::string err;
        BOOST_REQUIRE(args.ParseParameters(static_cast<int>(argv.size()),
                                           argv.data(), err));
    };

    // Explicit -noimportbitcoindatadir disables import.
    {
        ArgsManager args;
        SetupImportArg(args);
        parse(args, {"bitcoind", "-noimportbitcoindatadir"});
        std::optional<fs::path> src;
        bool explicit_src = false;
        std::string err;
        BOOST_CHECK(common::ResolveLegacyBitcoinImportSource(
            args, /*default_datadir_was_new=*/true, /*is_regtest=*/false, src,
            explicit_src, err));
        BOOST_CHECK(!src.has_value());
    }

    // Explicit -importbitcoindatadir=0 disables import.
    {
        ArgsManager args;
        SetupImportArg(args);
        parse(args, {"bitcoind", "-importbitcoindatadir=0"});
        std::optional<fs::path> src;
        bool explicit_src = false;
        std::string err;
        BOOST_CHECK(common::ResolveLegacyBitcoinImportSource(
            args, /*default_datadir_was_new=*/true, /*is_regtest=*/false, src,
            explicit_src, err));
        BOOST_CHECK(!src.has_value());
    }

    // Regtest disables default import unless explicit path is passed.
    {
        ArgsManager args;
        SetupImportArg(args);
        parse(args, {"bitcoind", "-regtest"});
        std::optional<fs::path> src;
        bool explicit_src = false;
        std::string err;
        BOOST_CHECK(common::ResolveLegacyBitcoinImportSource(
            args, /*default_datadir_was_new=*/true, /*is_regtest=*/true, src,
            explicit_src, err));
        BOOST_CHECK(!src.has_value());
    }

    // Explicit -importbitcoindatadir=<path> works on regtest with -datadir.
    {
        ArgsManager args;
        SetupImportArg(args);
        const std::string opt =
            "-importbitcoindatadir=" + fs::PathToString(legacy_dir);
        const std::string dd = "-datadir=" + fs::PathToString(base);
        parse(args, {"bitcoind", "-regtest", dd.c_str(), opt.c_str()});
        std::optional<fs::path> src;
        bool explicit_src = false;
        std::string err;
        BOOST_CHECK(common::ResolveLegacyBitcoinImportSource(
            args, /*default_datadir_was_new=*/false, /*is_regtest=*/true, src,
            explicit_src, err));
        BOOST_REQUIRE(src.has_value());
        BOOST_CHECK(explicit_src);
        BOOST_CHECK(fs::equivalent(*src, legacy_dir));
    }

    // Nonexistent explicit path returns false with an error message.
    {
        ArgsManager args;
        SetupImportArg(args);
        const std::string opt = "-importbitcoindatadir=" +
                                fs::PathToString(base / "does_not_exist");
        parse(args, {"bitcoind", opt.c_str()});
        std::optional<fs::path> src;
        bool explicit_src = false;
        std::string err;
        BOOST_CHECK(!common::ResolveLegacyBitcoinImportSource(
            args, /*default_datadir_was_new=*/true, /*is_regtest=*/false, src,
            explicit_src, err));
        BOOST_CHECK(!err.empty());
    }
}

BOOST_AUTO_TEST_CASE(config_and_block_file_import_read_only) {
    const fs::path root = m_args.GetDataDirNet() / "full_import_unit";
    const fs::path legacy_dir = root / "legacy";
    const fs::path target_dir = root / "target";
    fs::create_directories(target_dir);

    WriteTextFile(legacy_dir / "bitcoin.conf", "maxconnections=42\n");
    WriteTextFile(legacy_dir / "wallets" / "wallet.dat", "sentinel-wallet");
    WriteTextFile(legacy_dir / "regtest" / "blocks" / "blk00000.dat",
                  "block-file-0-data");
    WriteTextFile(legacy_dir / "regtest" / "blocks" / "blk00001.dat",
                  "block-file-1-data");
    WriteTextFile(legacy_dir / "regtest" / "blocks" / "blk00002.dat",
                  "block-file-2-active");
    WriteTextFile(legacy_dir / "regtest" / "blocks" / "rev00000.dat",
                  "undo-ignored");

    ArgsManager args;
    SetupImportArg(args);
    const std::string dd = "-datadir=" + fs::PathToString(target_dir);
    const std::string opt =
        "-importbitcoindatadir=" + fs::PathToString(legacy_dir);
    std::vector<const char *> argv{"bitcoind", "-regtest", dd.c_str(),
                                   opt.c_str()};
    std::string parse_err;
    BOOST_REQUIRE(args.ParseParameters(static_cast<int>(argv.size()),
                                       argv.data(), parse_err));

    common::LegacyImportState state;
    std::string err;
    BOOST_REQUIRE(common::PrepareLegacyBitcoinConfigImport(args, state, err));
    BOOST_CHECK(state.copied_config);
    BOOST_CHECK(fs::exists(target_dir / "ecashd.conf"));
    BOOST_CHECK_EQUAL(ReadTextFile(target_dir / "ecashd.conf"),
                      "maxconnections=42\n");
    // Source bitcoin.conf untouched.
    BOOST_CHECK_EQUAL(ReadTextFile(legacy_dir / "bitcoin.conf"),
                      "maxconnections=42\n");

    const auto res = common::ImportLegacyBitcoinBlocks(args, state, "regtest");
    BOOST_REQUIRE(res.ok);
    BOOST_CHECK(res.imported_blocks);
    BOOST_CHECK_EQUAL(res.hardlinked_files, 2U);
    BOOST_CHECK_EQUAL(res.copied_files, 1U);

    const fs::path dst_blocks = args.GetBlocksDirPath();
    BOOST_CHECK(fs::exists(dst_blocks / "blk00000.dat"));
    BOOST_CHECK(fs::exists(dst_blocks / "blk00001.dat"));
    BOOST_CHECK(fs::exists(dst_blocks / "blk00002.dat"));
    // rev*.dat and wallets/ must NOT be copied.
    BOOST_CHECK(!fs::exists(dst_blocks / "rev00000.dat"));
    BOOST_CHECK(!fs::exists(target_dir / "wallets" / "wallet.dat"));
    BOOST_CHECK(!fs::exists(target_dir / "regtest" / "wallets" / "wallet.dat"));

#ifndef WIN32
    // Finalized block files are hardlinked (same inode); last file is copied
    // (distinct inode).
    BOOST_CHECK_EQUAL(GetInode(legacy_dir / "regtest" / "blocks" / "blk00000.dat"),
                      GetInode(dst_blocks / "blk00000.dat"));
    BOOST_CHECK_EQUAL(GetInode(legacy_dir / "regtest" / "blocks" / "blk00001.dat"),
                      GetInode(dst_blocks / "blk00001.dat"));
    BOOST_CHECK_NE(GetInode(legacy_dir / "regtest" / "blocks" / "blk00002.dat"),
                   GetInode(dst_blocks / "blk00002.dat"));
#endif

    // Calling ImportLegacyBitcoinBlocks a second time is a no-op because target
    // already contains block files.
    const auto res2 = common::ImportLegacyBitcoinBlocks(args, state, "regtest");
    BOOST_REQUIRE(res2.ok);
    BOOST_CHECK(!res2.imported_blocks);
    BOOST_CHECK_EQUAL(res2.hardlinked_files, 0U);
    BOOST_CHECK_EQUAL(res2.copied_files, 0U);
}

BOOST_AUTO_TEST_SUITE_END()
