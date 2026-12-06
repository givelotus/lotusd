// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/legacy_import.h>

#include <common/args.h>
#include <logging.h>
#include <tinyformat.h>
#include <util/chaintype.h>
#include <util/fs_helpers.h>

#include <algorithm>
#include <system_error>
#include <utility>
#include <vector>

namespace common {

namespace {

bool IsDisabledImportValue(const ArgsManager &args) {
    if (args.IsArgNegated("-importbitcoindatadir")) {
        return true;
    }
    const auto val = args.GetArg("-importbitcoindatadir");
    if (!val.has_value()) {
        return false;
    }
    return *val == "0" || *val == "false";
}

bool PathsEquivalentOrEqual(const fs::path &a, const fs::path &b) {
    std::error_code ec;
    if (std::filesystem::exists(a, ec) && !ec &&
        std::filesystem::exists(b, ec) && !ec) {
        if (std::filesystem::equivalent(a, b, ec) && !ec) {
            return true;
        }
    }
    return std::filesystem::weakly_canonical(a, ec) ==
           std::filesystem::weakly_canonical(b, ec);
}

bool DirectoryContainsBlockFiles(const fs::path &blocks_dir) {
    std::error_code ec;
    if (!std::filesystem::is_directory(blocks_dir, ec) || ec) {
        return false;
    }
    for (const auto &entry : fs::directory_iterator(blocks_dir, ec)) {
        if (ec) {
            break;
        }
        std::error_code entry_ec;
        if (!entry.is_regular_file(entry_ec) || entry_ec) {
            continue;
        }
        if (ParseBlockFileNumber(fs::PathToString(entry.path().filename()))
                .has_value()) {
            return true;
        }
    }
    return false;
}

} // namespace

std::optional<uint32_t> ParseBlockFileNumber(const std::string &filename) {
    // Expect exact format "blkNNNNN.dat" (12 chars).
    if (filename.size() != 12) {
        return std::nullopt;
    }
    if (filename[0] != 'b' || filename[1] != 'l' || filename[2] != 'k' ||
        filename[8] != '.' || filename[9] != 'd' || filename[10] != 'a' ||
        filename[11] != 't') {
        return std::nullopt;
    }
    uint32_t num = 0;
    for (size_t i = 3; i < 8; ++i) {
        const char c = filename[i];
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        num = num * 10 + static_cast<uint32_t>(c - '0');
    }
    return num;
}

bool ResolveLegacyBitcoinImportSource(const ArgsManager &args,
                                      bool default_datadir_was_new,
                                      bool is_regtest,
                                      std::optional<fs::path> &source_out,
                                      bool &explicit_source_out,
                                      std::string &error) {
    source_out.reset();
    explicit_source_out = false;

    if (IsDisabledImportValue(args)) {
        return true;
    }

    const auto arg_val = args.GetArg("-importbitcoindatadir");
    if (arg_val.has_value()) {
        if (arg_val->empty() || *arg_val == "1" || *arg_val == "true") {
            // Explicitly enabled without a path: use default legacy dir unless
            // running on regtest (so tests never touch a developer's ~/.bitcoin).
            if (is_regtest) {
                return true;
            }
            const fs::path legacy = GetLegacyBitcoinDataDir();
            std::error_code ec;
            if (fs::is_directory(legacy, ec) && !ec) {
                source_out = legacy;
            }
            return true;
        }

        const fs::path explicit_path = fs::absolute(fs::PathFromString(*arg_val));
        std::error_code ec;
        if (!fs::is_directory(explicit_path, ec) || ec) {
            error = strprintf(
                "Specified legacy Bitcoin data directory \"%s\" does not exist.",
                *arg_val);
            return false;
        }
        source_out = explicit_path;
        explicit_source_out = true;
        return true;
    }

    // Default behavior when -importbitcoindatadir is not explicitly passed:
    // enabled only on first run when default ~/.ecashd does not yet exist,
    // -datadir was not explicitly overridden, and not running on regtest.
    if (!default_datadir_was_new || args.IsArgSet("-datadir") || is_regtest) {
        return true;
    }

    const fs::path legacy = GetLegacyBitcoinDataDir();
    std::error_code ec;
    if (fs::is_directory(legacy, ec) && !ec) {
        source_out = legacy;
    }
    return true;
}

bool PrepareLegacyBitcoinConfigImport(const ArgsManager &args,
                                      LegacyImportState &state,
                                      std::string &error) {
    state = LegacyImportState{};

    std::error_code ec;
    state.default_datadir_was_new =
        !args.IsArgSet("-datadir") &&
        !std::filesystem::exists(GetDefaultDataDir(), ec);

    bool is_regtest = false;
    try {
        is_regtest = (args.GetChainType() == ChainType::REGTEST);
    } catch (const std::exception &) {
        // Invalid chain combination will be reported by SelectParams() shortly.
        is_regtest = false;
    }

    if (!ResolveLegacyBitcoinImportSource(args, state.default_datadir_was_new,
                                          is_regtest, state.source_dir,
                                          state.explicit_source, error)) {
        return false;
    }

    if (!state.source_dir.has_value()) {
        return true;
    }

    const fs::path target_base = args.GetDataDirBase();
    if (target_base.empty() ||
        PathsEquivalentOrEqual(*state.source_dir, target_base)) {
        state.source_dir.reset();
        return true;
    }

    // If the user explicitly specified -conf, do not copy bitcoin.conf.
    if (args.IsArgSet("-conf")) {
        return true;
    }

    const fs::path src_conf = *state.source_dir / LEGACY_BITCOIN_CONF_FILENAME;
    const fs::path dst_conf = target_base / BITCOIN_CONF_FILENAME;

    if (std::filesystem::is_regular_file(src_conf, ec) && !ec &&
        !std::filesystem::exists(dst_conf, ec) && !ec) {
        if (!std::filesystem::exists(target_base, ec)) {
            // Preserve InitConfig's invariant of creating wallets/ for new
            // datadirs.
            try {
                fs::create_directories(target_base / "wallets");
            } catch (const fs::filesystem_error &e) {
                error = strprintf(
                    "Failed to create data directory %s: %s",
                    fs::quoted(fs::PathToString(target_base)), e.what());
                return false;
            }
        }
        std::filesystem::copy_file(src_conf, dst_conf,
                                   std::filesystem::copy_options::none, ec);
        if (ec) {
            error = strprintf(
                "Failed to copy legacy configuration file %s to %s: %s",
                fs::quoted(fs::PathToString(src_conf)),
                fs::quoted(fs::PathToString(dst_conf)), ec.message());
            return false;
        }
        state.copied_config = true;
        state.copied_config_src = src_conf;
        state.copied_config_dst = dst_conf;
    }

    return true;
}

LegacyBlockImportResult ImportLegacyBitcoinBlocks(
    const ArgsManager &args, const LegacyImportState &state,
    const std::string &net_subdir) {
    LegacyBlockImportResult result;

    if (state.copied_config) {
        LogPrintf("Legacy Bitcoin ABC import: copied configuration file %s -> %s\n",
                  fs::quoted(fs::PathToString(state.copied_config_src)),
                  fs::quoted(fs::PathToString(state.copied_config_dst)));
    }

    if (!state.source_dir.has_value()) {
        return result;
    }

    // Re-check in case ecashd.conf disabled import or switched to regtest.
    if (IsDisabledImportValue(args)) {
        return result;
    }
    if (!state.explicit_source && args.GetChainType() == ChainType::REGTEST) {
        return result;
    }

    const fs::path target_base = args.GetDataDirBase();
    if (target_base.empty() ||
        PathsEquivalentOrEqual(*state.source_dir, target_base)) {
        return result;
    }

    LogPrintf("Legacy Bitcoin ABC import: wallets in %s were left untouched "
              "(not copied or modified).\n",
              fs::quoted(fs::PathToString(*state.source_dir)));

    fs::path source_net_dir = *state.source_dir;
    if (!net_subdir.empty()) {
        source_net_dir /= fs::PathFromString(net_subdir);
    }
    const fs::path source_blocks_dir = source_net_dir / "blocks";
    const fs::path target_blocks_dir = args.GetBlocksDirPath();

    if (PathsEquivalentOrEqual(source_blocks_dir, target_blocks_dir)) {
        return result;
    }

    if (DirectoryContainsBlockFiles(target_blocks_dir)) {
        LogPrintf("Legacy Bitcoin ABC import: target blocks directory %s "
                  "already contains block files; skipping block import.\n",
                  fs::quoted(fs::PathToString(target_blocks_dir)));
        return result;
    }

    std::error_code ec;
    if (!fs::is_directory(source_blocks_dir, ec) || ec) {
        LogPrintf("Legacy Bitcoin ABC import: no blocks directory found at %s; "
                  "skipping block import.\n",
                  fs::quoted(fs::PathToString(source_blocks_dir)));
        return result;
    }

    std::vector<std::pair<uint32_t, fs::path>> block_files;
    for (const auto &entry : fs::directory_iterator(source_blocks_dir, ec)) {
        if (ec) {
            result.ok = false;
            result.error = strprintf(
                "Failed to scan legacy blocks directory %s: %s",
                fs::quoted(fs::PathToString(source_blocks_dir)), ec.message());
            return result;
        }
        std::error_code entry_ec;
        if (!entry.is_regular_file(entry_ec) || entry_ec) {
            continue;
        }
        const auto file_num =
            ParseBlockFileNumber(fs::PathToString(entry.path().filename()));
        if (file_num.has_value()) {
            block_files.emplace_back(*file_num, entry.path());
        }
    }

    if (block_files.empty()) {
        LogPrintf("Legacy Bitcoin ABC import: no blk*.dat files found in %s; "
                  "skipping block import.\n",
                  fs::quoted(fs::PathToString(source_blocks_dir)));
        return result;
    }

    std::sort(block_files.begin(), block_files.end(),
              [](const auto &a, const auto &b) { return a.first < b.first; });

    try {
        fs::create_directories(target_blocks_dir);
    } catch (const fs::filesystem_error &e) {
        result.ok = false;
        result.error = strprintf(
            "Failed to create target blocks directory %s: %s",
            fs::quoted(fs::PathToString(target_blocks_dir)), e.what());
        return result;
    }

    for (size_t i = 0; i < block_files.size(); ++i) {
        const bool is_last = (i + 1 == block_files.size());
        const fs::path &src = block_files[i].second;
        const fs::path dst = target_blocks_dir / src.filename();

        if (!is_last) {
            std::filesystem::create_hard_link(src, dst, ec);
            if (!ec) {
                ++result.hardlinked_files;
                continue;
            }
            LogPrintf("Legacy Bitcoin ABC import: hardlink failed for %s (%s); "
                      "falling back to copy.\n",
                      fs::quoted(fs::PathToString(src)), ec.message());
        }

        // Copy the last (active/appendable) block file, or fallback on hardlink
        // failure (e.g. cross-device EXDEV), so ecashd can never mutate a file
        // shared with Bitcoin ABC.
        std::filesystem::copy_file(src, dst,
                                   std::filesystem::copy_options::none, ec);
        if (ec) {
            result.ok = false;
            result.error = strprintf(
                "Failed to copy legacy block file %s to %s: %s",
                fs::quoted(fs::PathToString(src)),
                fs::quoted(fs::PathToString(dst)), ec.message());
            return result;
        }
        ++result.copied_files;
    }

    result.imported_blocks = true;
    LogPrintf("Legacy Bitcoin ABC import: imported %zu block file(s) from %s "
              "to %s (%zu hardlinked, %zu copied); triggering local reindex.\n",
              block_files.size(),
              fs::quoted(fs::PathToString(source_blocks_dir)),
              fs::quoted(fs::PathToString(target_blocks_dir)),
              result.hardlinked_files, result.copied_files);

    return result;
}

} // namespace common
