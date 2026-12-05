// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/chainstatemanager_args.h>

#include <arith_uint256.h>
#include <avalanche/avalanche.h>
#include <common/args.h>
#include <common/system.h>
#include <logging.h>
#include <node/coins_view_args.h>
#include <node/database_args.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>

#include <algorithm>
#include <chrono>
#include <optional>
#include <string>

namespace node {
std::optional<bilingual_str>
ApplyArgsManOptions(const ArgsManager &args, ChainstateManager::Options &opts) {
    if (auto value{args.GetIntArg("-checkblockindex")}) {
        // Interpret bare -checkblockindex argument as 1 instead of 0.
        opts.check_block_index =
            args.GetArg("-checkblockindex")->empty() ? 1 : *value;
    }

    if (auto value{args.GetBoolArg("-checkpoints")}) {
        opts.checkpoints_enabled = *value;
    }

    if (auto value{args.GetArg("-minimumchainwork")}) {
        if (auto min_work{uint256::FromUserHex(*value)}) {
            opts.minimum_chain_work = UintToArith256(*min_work);
        } else {
            return strprintf(Untranslated("Invalid minimum work specified "
                                          "(%s), must be up to %d hex digits"),
                             *value, uint256::size() * 2);
        }
    }

    if (auto value{args.GetArg("-assumevalid")}) {
        if (auto block_hash{BlockHash::FromUserHex(*value)}) {
            opts.assumed_valid_block = *block_hash;
        } else {
            return strprintf(
                Untranslated("Invalid assumevalid block hash specified (%s), "
                             "must be up to %d hex digits (or 0 to disable)"),
                *value, BlockHash::size() * 2);
        }
    }

    const bool defer_explicit{args.IsArgSet("-defersnapsynctree")};
    const bool snapsync_ready{args.GetBoolArg("-snapsync", DEFAULT_SNAPSYNC) &&
                              args.GetBoolArg("-reversesync", DEFAULT_REVERSESYNC)};
    const bool assumevalid_explicit{
        opts.assumed_valid_block && !opts.assumed_valid_block->IsNull()};
    if (defer_explicit) {
        opts.defer_snapsync_tree = args.GetBoolArg("-defersnapsynctree", true);
        if (opts.defer_snapsync_tree) {
            if (!snapsync_ready) {
                return Untranslated(
                    "-defersnapsynctree requires -snapsync=1 and -reversesync=1");
            }
            if (assumevalid_explicit) {
                return Untranslated("-defersnapsynctree requires -assumevalid=0");
            }
            opts.assumed_valid_block = BlockHash{};
        }
    } else {
        opts.defer_snapsync_tree = snapsync_ready && !assumevalid_explicit;
    }

    if (auto value{args.GetIntArg("-maxtipage")}) {
        opts.max_tip_age = std::chrono::seconds{*value};
    }

    ReadDatabaseArgs(args, opts.block_tree_db);
    ReadDatabaseArgs(args, opts.coins_db);
    ReadCoinsViewArgs(args, opts.coins_view);

    int script_threads = args.GetIntArg("-par", DEFAULT_SCRIPTCHECK_THREADS);
    if (script_threads <= 0) {
        // -par=0 means autodetect (number of cores - 1 script threads)
        // -par=-n means "leave n cores free" (number of cores - n - 1 script
        // threads)
        script_threads += GetNumCores();
    }
    // Subtract 1 because the main thread counts towards the par threads.
    opts.worker_threads_num = script_threads - 1;

    if (auto value{args.GetIntArg("-blockprefetch")}) {
        if (*value < 0 || *value > node::MAX_BLOCK_PREFETCH_THREADS) {
            return strprintf(
                Untranslated("-blockprefetch must be between 0 and %d"),
                MAX_BLOCK_PREFETCH_THREADS);
        }
        opts.block_prefetch_threads = int(*value);
    }

    if (auto value{args.GetBoolArg("-persistrecentheaderstime")}) {
        opts.store_recent_headers_time = *value;
    }

    // When supplied with a max_size of 0, both the signature cache and
    // script execution cache create the minimum possible cache (2
    // elements). Therefore, we can use 0 as a floor here.
    if (auto max_size = args.GetIntArg("-maxscriptcachesize")) {
        opts.script_execution_cache_bytes =
            std::max<int64_t>(*max_size, 0) * (1 << 20);
    }
    if (auto max_size = args.GetIntArg("-maxsigcachesize")) {
        opts.signature_cache_bytes =
            std::max<int64_t>(*max_size, 0) * (1 << 20);
        ;
    }

    if (auto value{args.GetBoolArg("-parkdeepreorg")}) {
        opts.park_deep_reorg = *value;
    }

    // Avalanche-parked chains stay parked unless the operator asks for
    // unparking. Finalized-batch mismatches are retried by work regardless;
    // see Chainstate::FindMostWorkChain.
    opts.automatic_unparking = args.GetBoolArg(
        "-automaticunparking",
        !args.GetBoolArg("-avalanche", AVALANCHE_DEFAULT_ENABLED));

    opts.replay_protection_activation_time =
        gArgs.GetIntArg("-replayprotectionactivationtime");

    return std::nullopt;
}
} // namespace node
