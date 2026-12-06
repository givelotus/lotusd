// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COMMON_LEGACY_IMPORT_H
#define BITCOIN_COMMON_LEGACY_IMPORT_H

#include <util/fs.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

class ArgsManager;

namespace common {

struct LegacyImportState {
    //! Whether the default ecashd datadir did not yet exist prior to InitConfig.
    bool default_datadir_was_new{false};
    //! Resolved legacy Bitcoin ABC datadir, if import is enabled.
    std::optional<fs::path> source_dir;
    //! Whether source_dir was explicitly specified via -importbitcoindatadir=<path>.
    bool explicit_source{false};
    //! Whether bitcoin.conf was copied to ecashd.conf during InitConfig.
    bool copied_config{false};
    //! Source and destination paths of the copied config file (for logging).
    fs::path copied_config_src;
    fs::path copied_config_dst;
};

struct LegacyBlockImportResult {
    bool ok{true};
    bool imported_blocks{false};
    size_t hardlinked_files{0};
    size_t copied_files{0};
    std::string error;
};

/**
 * Parse a block filename of the form "blkNNNNN.dat" (exactly 5 ASCII digits).
 * Returns the parsed file number, or std::nullopt if the filename does not match.
 */
std::optional<uint32_t> ParseBlockFileNumber(const std::string &filename);

/**
 * Resolve whether legacy Bitcoin ABC datadir import should run and from which
 * source directory. Never modifies any files.
 *
 * Returns true on success (setting source_out if import is enabled, or leaving
 * it empty if disabled/skipped). Returns false with error populated if an
 * explicit -importbitcoindatadir=<path> points to a non-existent directory.
 */
bool ResolveLegacyBitcoinImportSource(const ArgsManager &args,
                                      bool default_datadir_was_new,
                                      bool is_regtest,
                                      std::optional<fs::path> &source_out,
                                      bool &explicit_source_out,
                                      std::string &error);

/**
 * Phase 1 (before ReadConfigFiles):
 * Resolve the legacy source directory and, if bitcoin.conf exists in the source
 * directory and ecashd.conf does not yet exist in the target data directory,
 * copy bitcoin.conf -> ecashd.conf read-only.
 */
bool PrepareLegacyBitcoinConfigImport(const ArgsManager &args,
                                      LegacyImportState &state,
                                      std::string &error);

/**
 * Phase 2 (after InitLogging and datadir lock, before LoadChainstate):
 * Import finalized blk*.dat files by hardlink (falling back to copy on error)
 * and the highest-numbered blk*.dat file by copy from the active network's
 * blocks/ directory in the legacy Bitcoin ABC datadir. Never touches wallets/.
 */
LegacyBlockImportResult ImportLegacyBitcoinBlocks(
    const ArgsManager &args, const LegacyImportState &state,
    const std::string &net_subdir);

} // namespace common

#endif // BITCOIN_COMMON_LEGACY_IMPORT_H
