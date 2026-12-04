#include <node/peerman_args.h>
#include <node/snowstorm.h>

#include <chainparams.h>
#include <common/args.h>
#include <net_processing.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <node/txadmission.h>

#include <algorithm>
#include <limits>
#include <thread>

namespace node {

void ApplyArgsManOptions(const ArgsManager &argsman,
                         PeerManager::Options &options) {
    if (auto value{argsman.GetIntArg("-maxorphantx")}) {
        options.max_orphan_txs = uint32_t(std::clamp<int64_t>(
            *value, 0, std::numeric_limits<uint32_t>::max()));
    }

    if (auto value{argsman.GetIntArg("-blockreconstructionextratxn")}) {
        options.max_extra_txs = uint32_t(std::clamp<int64_t>(
            *value, 0, std::numeric_limits<uint32_t>::max()));
    }

    if (auto value{argsman.GetBoolArg("-capturemessages")}) {
        options.capture_messages = *value;
    }

    if (auto value{argsman.GetBoolArg("-blocksonly")}) {
        options.ignore_incoming_txs = *value;
    }

    if (auto value{argsman.GetIntArg("-maxaddrtosend")}) {
        options.max_addr_to_send = size_t(std::max(int64_t{0}, *value));
    }

    if (auto value{argsman.GetIntArg("-blockmessagecache")}) {
        options.block_message_cache_bytes =
            size_t(std::clamp<int64_t>(*value, 0, 65536)) << 20;
    }

    if (auto value{argsman.GetIntArg("-txrelaytick")}) {
        options.txrelay_tick = std::chrono::milliseconds{
            std::clamp<int64_t>(*value, count_milliseconds(MIN_TXRELAY_TICK),
                                count_milliseconds(MAX_TXRELAY_TICK))};
    }

    if (auto value{argsman.GetIntArg("-txrelayfanoutmin")}) {
        options.txrelay_fanout_min =
            size_t(std::clamp<int64_t>(*value, 0, 1000));
    }
    if (auto value{argsman.GetArg("-txrelayfanoutpct")}) {
        int64_t millionths{0};
        if (ParseFixedPoint(*value, 6, &millionths)) {
            options.txrelay_fanout_pct =
                std::clamp(double(millionths) / 1e6, 0.0, 1.0);
        }
    }
    if (auto value{argsman.GetIntArg("-txrelayfanoutmax")}) {
        options.txrelay_fanout_max =
            size_t(std::clamp<int64_t>(*value, 0, 100000));
    }
    if (auto value{argsman.GetIntArg("-txrelayratemax")}) {
        options.txrelay_rate_max = uint64_t(std::max<int64_t>(*value, 1));
    }

    if (auto value{argsman.GetBoolArg("-txrelayshortids")}) {
        options.txrelay_shortids = *value;
    }
    if (auto value{argsman.GetIntArg("-txrelaytestshortidbits")};
        value && Params().GetChainType() == ChainType::REGTEST) {
        options.txrelay_shortid_bits =
            unsigned(std::clamp<int64_t>(*value, 1, 64));
    }

    if (auto value{argsman.GetBoolArg("-txrelaypushhb")}) {
        options.txrelay_push_hb = *value;
    }
    if (auto value{argsman.GetIntArg("-txreconinterval")}) {
        options.txrecon_interval = std::chrono::milliseconds{
            std::clamp<int64_t>(*value, 0, 3'600'000)};
    } else if (argsman.GetBoolArg("-snowstorm", node::DEFAULT_SNOWSTORM)) {
        // Snowstorm replaces legacy Merklix window reconciliation; avoid
        // burning msghand CPU on redundant 250ms MERKLIXSYNC scans unless
        // -txreconinterval is explicitly configured.
        options.txrecon_interval = std::chrono::milliseconds{0};
    }
    if (auto value{argsman.GetIntArg("-txreconwindow")}) {
        options.txrecon_window =
            std::chrono::seconds{std::clamp<int64_t>(*value, 1, 86'400)};
    }

    options.parallel_admission =
        argsman.GetBoolArg("-parallelmempool", node::DEFAULT_PARALLEL_MEMPOOL);
    options.parallel_admission_threads = int(std::clamp<int64_t>(
        argsman.GetIntArg("-parallelmempoolthreads",
                          node::DEFAULT_PARALLEL_MEMPOOL_THREADS),
        0, node::MAX_PARALLEL_MEMPOOL_THREADS));
    if (options.parallel_admission_threads == 0) {
        options.parallel_admission_threads =
            std::min(int(std::max(1U, std::thread::hardware_concurrency())),
                     node::MAX_PARALLEL_MEMPOOL_THREADS);
    }

    if (auto value{argsman.GetIntArg("-avacooldown")}) {
        options.avalanche_cooldown = std::max(int64_t{0}, *value);
    }

    if (auto value{argsman.GetIntArg("-avalanchepeerreplacementcooldown")}) {
        options.avalanche_peer_replacement_cooldown =
            std::max(int64_t{0}, *value);
    }
}

} // namespace node
