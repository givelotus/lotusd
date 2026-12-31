// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/mining_pool.h>

#include <arith_uint256.h>
#include <base58.h>
#include <avalanche/avalanche.h>
#include <avalanche/processor.h>
#include <avalanche/treasury.h>
#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <config.h>
#include <consensus/activation.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/common.h>
#include <crypto/ripemd160.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key_io.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/header.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/transaction.h>
#include <lotus_v2/address.h>
#include <node/context.h>
#include <lotus_v2/node_profile.h>
#include <node/miner.h>
#include <primitives/v2_outputs.h>
#include <node/snapshot.h>
#include <node/pool_payout.h>
#include <policy/block/rtt.h>
#include <policy/block/stakingrewards.h>
#include <policy/block/treasury.h>
#include <pow/pow.h>
#include <random.h>
#include <node/kernel_notifications.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <addresstype.h>
#include <script/solver.h>
#include <streams.h>
#include <timedata.h>
#include <tinyformat.h>
#include <txmempool.h>
#include <util/fs_helpers.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/thread.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <algorithm>
#include <cmath>
#include <cctype>
#include <cstring>
#include <set>
#include <system_error>

namespace lotus::v2::node {

namespace {

/**
 * A target is a number the block hash is compared with, so it is written as
 * a number: most significant digit first. It is held in a uint256 as the
 * bytes proof of work reads, least significant first.
 */
std::string TargetHex(const uint256 &target) {
    return UintToArith256(target).GetHex();
}
PoolPayee PayeeOf(const CTxOut &payout) {
    return payout.vBranches.at(0);
}

CTxOut PayeeOutput(const PoolPayee &payee, Amount value) {
    Output output;
    output.branches = {payee};
    output.paths = {{0}};
    CTxOut out = CTxOut::FromV2Output(output);
    out.nValue = value;
    return out;
}

//! The longest pause between two tries to submit a held block.
constexpr int64_t MAX_HELD_RETRY_PAUSE_SEC = 16;

//! What the node said about one block while it was submitted.
class BlockVerdict final : public CValidationInterface {
public:
    explicit BlockVerdict(const BlockHash &hash) : m_hash{hash} {}
    BlockValidationState Get() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_state;
    }

protected:
    void BlockChecked(const CBlock &block,
                      const BlockValidationState &state) override {
        if (block.GetHash() != m_hash) return;
        std::lock_guard<std::mutex> lock(m_mutex);
        m_state = state;
    }

private:
    const BlockHash m_hash;
    mutable std::mutex m_mutex;
    BlockValidationState m_state;
};

void DeleteHeldFile(const fs::path &path) {
    std::error_code error;
    if (!fs::remove(path, error) && error) {
        // Harmless: the next start looks at it again.
        LogError("Cannot delete %s, from the pool's held blocks: %s\n",
                 fs::PathToString(path), error.message());
    }
}

} // namespace

UniValue ShareSubmissionResult::ToUniValue() const {
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("accepted", accepted);
    obj.pushKV("reason", reason.empty() ? (accepted ? "accepted" : "rejected")
                                        : reason);
    obj.pushKV("block_found", block_found);
    if (block_found && !block_hash.IsNull()) {
        obj.pushKV("block_hash", block_hash.GetHex());
    } else {
        obj.pushKV("block_hash", NullUniValue);
    }
    if (!share_hash.IsNull()) {
        obj.pushKV("share_hash", share_hash.GetHex());
    }
    if (!share_target.IsNull()) {
        obj.pushKV("share_target", TargetHex(share_target));
    }
    obj.pushKV("accepted_shares", accepted_shares);
    obj.pushKV("rejected_shares", rejected_shares);
    obj.pushKV("newsletter_credits_usd_cents", newsletter_credits_usd_cents);
    obj.pushKV("subscription_unlocked", subscription_unlocked);
    return obj;
}

MiningPoolManager::MiningPoolManager()
    : m_coinbase_salt(FastRandomContext().rand64()) {}

MiningPoolManager::~MiningPoolManager() {
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stopping = true;
    }
    m_release_wake.notify_all();
    if (m_releaser.joinable()) m_releaser.join();
}

Amount MiningPoolManager::OperatorCommission(Amount miner_slice, uint16_t bps) {
    if (miner_slice < Amount::zero() || bps > 10000)
        throw std::invalid_argument("Invalid pool commission amount or basis points");
    const int64_t sats = miner_slice / SATOSHI;
    // Divide first so no intermediate exceeds the original nonnegative amount.
    return ((sats / 10000) * bps + ((sats % 10000) * bps) / 10000) * SATOSHI;
}

uint16_t MiningPoolManager::ParseOperatorFeePercent(const std::string &percent) {
    auto invalid = []() -> uint16_t {
        throw std::invalid_argument("Pool fee percent must be 0..100 with at most two decimal places");
    };
    const auto dot = percent.find('.');
    const size_t integer_end = dot == std::string::npos ? percent.size() : dot;
    if (integer_end == 0) return invalid();
    uint16_t whole = 0;
    for (size_t i = 0; i < integer_end; ++i) {
        if (percent[i] < '0' || percent[i] > '9') return invalid();
        whole = whole * 10 + percent[i] - '0';
        if (whole > 100) return invalid();
    }
    uint16_t fraction = 0;
    if (dot != std::string::npos) {
        const auto digits = percent.size() - dot - 1;
        if (digits == 0 || digits > 2) return invalid();
        for (size_t i = dot + 1; i < percent.size(); ++i) {
            if (percent[i] < '0' || percent[i] > '9') return invalid();
            fraction = fraction * 10 + percent[i] - '0';
        }
        if (digits == 1) fraction *= 10;
    }
    const uint16_t bps = whole * 100 + fraction;
    return bps <= 10000 ? bps : invalid();
}

void MiningPoolManager::Configure(const ArgsManager &args,
                                  const Config &config,
                                  const fs::path &unpaid_path) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_stopping) {
        throw std::runtime_error("Built-in mining pool is stopping");
    }
    if (m_next_job_id != 1 || !m_workers.empty()) {
        throw std::logic_error("Mining pool configuration is frozen after first use");
    }
    m_operator_fee_bps = ParseOperatorFeePercent(
        args.GetArg("-poolfeepercent", DEFAULT_POOL_FEE_PERCENT));
    m_initial_share_target =
        GetInitialShareTarget(config.GetChainParams().GetConsensus());
    m_enabled = args.GetBoolArg("-miningpool", DEFAULT_MINING_POOL_ENABLED);
    m_pool_address_arg = args.GetArg("-pooladdress", "");
    const int64_t spacing = args.GetIntArg(
        "-pooltargetspacing", DEFAULT_POOL_TARGET_SPACING_SEC);
    m_target_spacing_sec = std::clamp<int64_t>(spacing, 1, 86400);
    m_config = &config;
    m_fallback_payout.reset();
    m_payout_error = "Native pool requires an explicit -pooladdress for this network";
    std::string error;
    const auto address = DecodeAddress(m_pool_address_arg, error);
    const auto network = config.GetChainParams().GetChainTypeString() == "main"
                             ? AddressNetwork::MAINNET
                         : config.GetChainParams().GetChainTypeString() == "regtest"
                             ? AddressNetwork::REGTEST : AddressNetwork::TESTNET;
    if (address && address->network == network) {
        Output output;
        output.branches = {address->BranchRoot()};
        output.paths = {{0}};
        m_fallback_payout = CTxOut::FromV2Output(output);
        m_payout_error.clear();
    }
    // The fee goes to the operator's -poolfeeaddress, or to the network's
    // fund payee. That default equals the treasury's default destination but
    // is read here once: a treasury vote never moves the pool's fee.
    m_fee_payout.reset();
    m_fee_address = args.GetArg("-poolfeeaddress", "");
    const CScript &default_fee_script =
        config.GetChainParams().GetConsensus().defaultPoolFeeScript;
    if (!m_fee_address.empty()) {
        const auto fee_address = DecodeAddress(m_fee_address, error);
        if (fee_address && fee_address->network == network) {
            Output output;
            output.branches = {fee_address->BranchRoot()};
            output.paths = {{0}};
            m_fee_payout = CTxOut::FromV2Output(output);
        }
    } else if (!default_fee_script.empty()) {
        m_fee_payout = V0LeafOutput(Amount::zero(), default_fee_script);
        if (const auto dest = NativePayeeDestination(default_fee_script)) {
            m_fee_address = EncodeDestination(*dest, config);
        }
    }
    if (m_operator_fee_bps != 0 && !m_fee_payout && m_payout_error.empty()) {
        m_fallback_payout.reset();
        m_payout_error = "The pool fee needs a native -poolfeeaddress for this network";
    }
    // Unpaid shares outlive the process. A file that cannot be used stops
    // the pool from starting.
    m_unpaid = PoolUnpaidState{};
    m_unpaid_path = unpaid_path;
    m_unpaid_dirty = false;
    if (!m_unpaid_path.empty()) {
        if (auto state = ReadPoolUnpaid(
                m_unpaid_path, config.GetChainParams().DiskMagic())) {
            m_unpaid = std::move(*state);
        }
        m_held_dir = m_unpaid_path.parent_path() / HELD_BLOCKS_DIRNAME;
        try {
            TryCreateDirectories(m_held_dir);
            DirectoryCommit(m_held_dir.parent_path());
            for (const auto &entry : fs::directory_iterator(m_held_dir)) {
                if (entry.path().extension() != ".dat") {
                    // The node was stopped while it wrote this one.
                    DeleteHeldFile(entry.path());
                    continue;
                }
                auto file = ReadPoolHeldBlock(
                    entry.path(), config.GetChainParams().DiskMagic());
                if (!file) continue;
                HeldBlock held;
                static_cast<PoolHeldBlock &>(held) = std::move(*file);
                held.hash = held.block->GetHash();
                held.saved = true;
                LogInfo("The pool still holds block %s, to submit from %s\n",
                        held.hash.ToString(),
                        FormatISO8601DateTime(held.release_time));
                m_restored.push_back(std::move(held));
            }
        } catch (const fs::filesystem_error &e) {
            // The pool works, and holds blocks in memory.
            LogError("Cannot read the pool's held blocks: %s\n", e.what());
        }
        std::ranges::sort(m_restored, {}, [](const HeldBlock &held) {
            return held.block->nHeight;
        });
    }
    m_configured = true;
}

void MiningPoolManager::Reset() {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_active_operations != 0) {
        throw std::logic_error(
            "Cannot reset mining pool with active operations");
    }
    m_next_job_id = 1;
    m_next_nonce_prefix = 1;
    m_coinbase_salt = FastRandomContext().rand64();
    m_jobs.clear();
    m_job_order.clear();
    m_idle_jobs.clear();
    m_idle_rank.clear();
    m_template_txs.clear();
    m_job_bytes = 0;
    m_tip = BlockHash();
    m_workers.clear();
    m_hashrate_time_ms.reset();
    m_held.reset();
    m_restored.clear();
    m_replaced.clear();
    m_submitted.clear();
    m_unpaid = PoolUnpaidState{};
    m_unpaid_dirty = true;
    SaveUnpaidLocked();
    m_last_job_terms.reset();
    m_fewest_worker_outputs.reset();
    m_total_accepted_shares = 0;
    m_total_rejected_shares = 0;
    m_blocks_found = 0;
    m_total_work = 0.0;
    m_http_rate_limiter.Reset();
}

int64_t PoolRateLimiter::CheckAndRecord(const std::string &peer_key,
                                        int64_t now_ms) {
    if (m_window_ms <= 0 || m_max_requests == 0 || m_max_buckets == 0) {
        return 0;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    const int64_t cutoff = now_ms - m_window_ms;
    auto retry_after = [cutoff](int64_t oldest_ms) -> int64_t {
        const int64_t remaining_ms = oldest_ms - cutoff;
        if (remaining_ms <= 0) {
            return 1;
        }
        return std::max<int64_t>(1, (remaining_ms + 999) / 1000);
    };

    auto it = m_buckets.find(peer_key);
    if (it == m_buckets.end()) {
        if (m_buckets.size() >= m_max_buckets) {
            const std::string &oldest_key = m_lru.front();
            auto oldest_it = m_buckets.find(oldest_key);
            if (oldest_it != m_buckets.end() &&
                !oldest_it->second.timestamps.empty() &&
                oldest_it->second.timestamps.back() > cutoff) {
                return retry_after(oldest_it->second.timestamps.back());
            }
            if (oldest_it != m_buckets.end()) {
                m_buckets.erase(oldest_it);
            }
            m_lru.pop_front();
        }
        m_lru.push_back(peer_key);
        auto lru_it = std::prev(m_lru.end());
        Bucket bucket;
        bucket.timestamps.push_back(now_ms);
        bucket.lru_it = lru_it;
        m_buckets.emplace(peer_key, std::move(bucket));
        return 0;
    }

    auto &timestamps = it->second.timestamps;
    while (!timestamps.empty() && timestamps.front() <= cutoff) {
        timestamps.pop_front();
    }
    if (timestamps.size() >= m_max_requests) {
        return retry_after(timestamps.front());
    }
    timestamps.push_back(now_ms);
    m_lru.splice(m_lru.end(), m_lru, it->second.lru_it);
    return 0;
}

void PoolRateLimiter::Reset() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_buckets.clear();
    m_lru.clear();
}

int64_t MiningPoolManager::CheckHTTPRequestRateLimit(
    const std::string &peer_key, int64_t now_ms) {
    return m_http_rate_limiter.CheckAndRecord(
        peer_key, now_ms > 0 ? now_ms : GetTimeMillis());
}

MiningPoolManager::Operation::Operation(MiningPoolManager &pool)
    : m_pool(pool) {
    std::lock_guard<std::mutex> lock(m_pool.m_mutex);
    if (!m_pool.m_configured || !m_pool.m_enabled || m_pool.m_stopping) {
        throw std::runtime_error("Built-in mining pool is unavailable");
    }
    ++m_pool.m_active_operations;
}

MiningPoolManager::Operation::~Operation() {
    std::lock_guard<std::mutex> lock(m_pool.m_mutex);
    if (--m_pool.m_active_operations == 0) m_pool.m_drained.notify_all();
}

bool MiningPoolManager::IsEnabled() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_configured && m_enabled && !m_stopping;
}

void MiningPoolManager::Interrupt() {
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stopping = true;
    }
    m_release_wake.notify_all();
}

void MiningPoolManager::Stop() {
    Interrupt();
    if (m_releaser.joinable()) m_releaser.join();
    std::unique_lock<std::mutex> lock(m_mutex);
    m_drained.wait(lock, [this] { return m_active_operations == 0; });
    SaveUnpaidLocked();
}

void MiningPoolManager::StartReleasing(::node::NodeContext &node) {
    m_releaser = std::thread(&util::TraceThread, "poolheld", [this, &node] {
        std::unique_lock<std::mutex> lock(m_mutex);
        while (!m_release_wake.wait_for(lock, std::chrono::seconds{1},
                                        [this] { return m_stopping; })) {
            lock.unlock();
            try {
                ReleaseHeldBlock(node);
            } catch (const V2StateCacheError &failure) {
                // As on any thread that reads the tree: the node stops.
                if (!node.notifications) throw;
                StopOnTreeStoreFailure(*node.notifications, failure);
            }
            lock.lock();
        }
    });
}

void MiningPoolManager::SetTargetSpacingSec(int64_t spacing_sec) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_target_spacing_sec = std::clamp<int64_t>(spacing_sec, 1, 86400);
}

void MiningPoolManager::SetWorkerShareTarget(const std::string &worker_id,
                                             const uint256 &target,
                                             const Config &config) {
    std::lock_guard<std::mutex> lock(m_mutex);
    PoolWorker &worker = GetOrCreateWorkerLocked(worker_id, config);
    if (worker.share_target != target) {
        worker.share_target = target;
        worker.recent_share_intervals_ms.clear();
    }
}

CTxOut MiningPoolManager::GetFallbackPayoutLocked() const {
    if (!m_fallback_payout) throw std::runtime_error(m_payout_error);
    return *m_fallback_payout;
}

CTxOut MiningPoolManager::ResolveWorkerPayoutLocked(
    const std::string &worker_id, const Config &config,
    bool &is_newsletter_out) const {
    if (worker_id.size() > POOL_MAX_WORKER_ID_SIZE) {
        throw std::runtime_error(strprintf(
            "Worker id is longer than %u bytes", POOL_MAX_WORKER_ID_SIZE));
    }
    is_newsletter_out = worker_id.rfind("sub:", 0) == 0;
    if (is_newsletter_out || worker_id.empty() || worker_id == "default")
        return GetFallbackPayoutLocked();
    const auto dot = worker_id.find('.');
    const auto address_text = worker_id.substr(0, dot);
    std::string error;
    const auto address = DecodeAddress(address_text, error);
    if (address) {
        const auto network = config.GetChainParams().GetChainTypeString() == "main"
                                 ? AddressNetwork::MAINNET
                             : config.GetChainParams().GetChainTypeString() == "regtest"
                                 ? AddressNetwork::REGTEST : AddressNetwork::TESTNET;
        if (address->network != network)
            throw std::runtime_error("Native worker address is for another network");
        Output output;
        output.branches = {address->BranchRoot()};
        output.paths = {{0}};
        return CTxOut::FromV2Output(output);
    }
    // A legacy Base58 address is short and alphanumeric too. Never silently
    // treat a real legacy recipient, or malformed native address, as a label.
    std::string normalized = address_text;
    std::transform(normalized.begin(), normalized.end(), normalized.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    std::vector<uint8_t> legacy_payload;
    const bool legacy_base58 = DecodeBase58Check(address_text, legacy_payload, 21) &&
                               legacy_payload.size() == 21;
    if (legacy_base58 ||
        IsValidDestination(DecodeDestination(address_text, config.GetChainParams())) ||
        normalized.rfind("rxpi1", 0) == 0 || normalized.rfind("txpi1", 0) == 0 ||
        normalized.rfind("xpi1", 0) == 0)
        throw std::runtime_error("Worker payout requires a valid native address for this network");
    // Symbolic worker labels explicitly pay the configured pool recipient.
    // Never invent a key or reinterpret a legacy script/address as native VM.
    if (dot == std::string::npos && worker_id.find(':') == std::string::npos &&
        !IsHex(worker_id) && worker_id.size() < 40 &&
        std::all_of(worker_id.begin(), worker_id.end(), [](unsigned char c) {
            return std::isalnum(c) || c == '_' || c == '-';
        })) return GetFallbackPayoutLocked();
    throw std::runtime_error("Worker payout requires a valid native address for this network");
}

uint256 MiningPoolManager::GetInitialShareTarget(
    const Consensus::Params &params) {
    if (params.fPowNoRetargeting) {
        // On regtest, network powLimit is 0x7fffff... (50% of hash space).
        // Set initial share_target to 0xbfffff... (75% of hash space) so:
        // - [0x00.., 0x7f..] meets both share_target and network_target
        // - (0x7f.., 0xbf..] meets share_target only (share without block)
        // - (0xbf.., 0xff..] exceeds share_target ("high-hash" rejection)
        uint256 target;
        std::memset(target.begin(), 0xff, 32);
        *(target.begin() + 31) = 0xbf;
        return target;
    }
    return params.powLimit;
}

uint64_t MiningPoolManager::ShareWeight(const uint256 &share_target,
                                        const uint256 &pow_limit) {
    // powLimit / target in POOL_SHARE_WEIGHT_UNITs, by integer division. At
    // least one unit and at most 2^48 of them.
    arith_uint256 divisor = UintToArith256(share_target) >> 16;
    if (divisor == 0) {
        divisor = 1;
    }
    const arith_uint256 weight = UintToArith256(pow_limit) / divisor;
    const uint64_t most = uint64_t{1} << 48;
    if (weight > arith_uint256{most}) {
        return most;
    }
    return std::max<uint64_t>(1, weight.GetLow64());
}

void MiningPoolManager::SaveUnpaidLocked() const {
    if (!m_unpaid_dirty || m_unpaid_path.empty() || !m_config) {
        return;
    }
    if (WritePoolUnpaid(m_unpaid_path, m_config->GetChainParams().DiskMagic(),
                        m_unpaid)) {
        m_unpaid_dirty = false;
    }
    m_unpaid_saved_ms =
        TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
}

BlockHash MiningPoolManager::SyncUnpaid(ChainstateManager &chainman) {
    std::lock_guard<std::mutex> sync(m_unpaid_sync_mutex);
    std::vector<BlockHash> blocks;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto *records : {&m_unpaid.applied, &m_unpaid.pending}) {
            for (const PoolBlockRecord &record : *records) {
                blocks.push_back(record.hash);
            }
        }
    }
    std::set<BlockHash> on_chain;
    int tip_height;
    BlockHash tip;
    {
        LOCK(cs_main);
        const CChain &chain = chainman.ActiveChain();
        tip_height = chain.Height();
        tip = chain.Tip() ? chain.Tip()->GetBlockHash() : BlockHash();
        for (const BlockHash &hash : blocks) {
            const CBlockIndex *index =
                chainman.m_blockman.LookupBlockIndex(hash);
            if (index && chain.Contains(index)) {
                on_chain.insert(hash);
            }
        }
        std::lock_guard<std::mutex> lock(m_mutex);
        m_tip = tip;
    }
    // A block found since `blocks` was read is not in on_chain and stays
    // pending until the next call.
    std::lock_guard<std::mutex> lock(m_mutex);
    if (ReconcilePoolUnpaid(
            m_unpaid,
            [&](const BlockHash &hash) { return on_chain.count(hash) > 0; },
            tip_height)) {
        m_unpaid_dirty = true;
        SaveUnpaidLocked();
    }
    return tip;
}

PoolUnpaidState MiningPoolManager::GetUnpaid() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_unpaid;
}

std::vector<PoolPayment>
MiningPoolManager::NextPaymentsLocked(const JobTerms &terms,
                                      const PoolPayee &asking,
                                      std::vector<PoolWork> *work) const {
    PoolSettlement settlement =
        ComputePoolSettlement(m_unpaid.unpaid, m_unpaid.round,
                              terms.worker_reward, terms.max_worker_outputs,
                              terms.dust);
    if (settlement.payments.empty() &&
        terms.worker_reward > Amount::zero() &&
        terms.worker_reward >= terms.dust && terms.max_worker_outputs > 0) {
        settlement.payments.push_back({asking, terms.worker_reward});
    }
    if (work) {
        *work = std::move(settlement.paid);
        work->insert(work->end(), settlement.dropped.begin(),
                     settlement.dropped.end());
    }
    return std::move(settlement.payments);
}

PoolWorker &MiningPoolManager::GetOrCreateWorkerLocked(
    const std::string &worker_id, const Config &config) {
    const std::string key = worker_id.empty() ? "default" : worker_id;
    auto it = m_workers.find(key);
    if (it != m_workers.end()) {
        return it->second;
    }

    PoolWorker worker;
    worker.worker_id = key;
    worker.payout = ResolveWorkerPayoutLocked(
        key, config, worker.is_newsletter_subscriber);
    worker.share_target =
        GetInitialShareTarget(config.GetChainParams().GetConsensus());
    worker.nonce_prefix = (m_next_nonce_prefix & 0x00FFFFFFU);
    if (worker.nonce_prefix == 0) {
        m_next_nonce_prefix = 1;
        worker.nonce_prefix = 1;
    }
    ++m_next_nonce_prefix;

    // A worker id costs nothing to make up: past the cap, a new worker
    // takes the place of a worker without an accepted share
    // (JobWithoutShareLocked), which keeps one job alone. With none, there
    // is no room; a worker that has done work is never forgotten for one
    // that has not (its unpaid shares are never forgotten).
    if (m_workers.size() >= POOL_MAX_WORKERS) {
        const std::optional<uint64_t> job =
            JobWithoutShareLocked(PayeeOf(worker.payout), /*joined=*/false);
        if (!job) {
            throw MiningJobRetry("The pool has no room for another worker");
        }
        EraseJobLocked(m_jobs.find(*job));
    }

    auto [inserted_it, _] = m_workers.emplace(key, std::move(worker));
    return inserted_it->second;
}

void MiningPoolManager::SetIdleJobLocked(const PoolWorker &worker,
                                         uint64_t job_id, bool idle) {
    const PoolPayee payee = PayeeOf(worker.payout);
    std::set<uint64_t> &jobs = m_idle_jobs[payee];
    if (!jobs.empty()) {
        m_idle_rank.erase({-jobs.size(), *jobs.begin()});
    }
    if (idle) {
        jobs.insert(job_id);
    } else {
        jobs.erase(job_id);
    }
    if (jobs.empty()) {
        m_idle_jobs.erase(payee);
    } else {
        m_idle_rank.emplace(std::pair{-jobs.size(), *jobs.begin()}, payee);
    }
}

std::optional<uint64_t>
MiningPoolManager::JobWithoutShareLocked(const PoolPayee &asking,
                                         bool joined) const {
    if (m_idle_rank.empty()) {
        return std::nullopt;
    }
    // The asking payee comes before its equals once it has a worker besides
    // the new one, so that its names take only its own places.
    const auto [most, first_job] = m_idle_rank.begin()->first;
    if (const auto own = m_idle_jobs.find(asking); own != m_idle_jobs.end()) {
        const size_t workers = own->second.size() + (joined ? 0 : 1);
        if (workers > 1 && workers >= -most) {
            return *own->second.begin();
        }
    }
    return first_job;
}

void MiningPoolManager::EraseJobLocked(
    std::map<uint64_t, PoolJob>::iterator it) {
    const PoolJob &job = it->second;
    if (const auto worker = m_workers.find(job.worker_key);
        worker != m_workers.end()) {
        PoolWorker &w = worker->second;
        m_job_order.erase({w.last_share_time_ms, job.job_id});
        if (w.last_share_time_ms == 0) {
            SetIdleJobLocked(w, job.job_id, false);
        }
        std::erase(w.jobs, job.job_id);
        if (w.jobs.empty()) {
            m_workers.erase(worker);
        }
    }
    if (const auto tmpl = m_template_txs.find(job.subtree_a_root);
        tmpl != m_template_txs.end() && --tmpl->second.jobs == 0) {
        m_job_bytes -= tmpl->second.txs->size() * sizeof(CTransactionRef);
        m_template_txs.erase(tmpl);
    }
    m_job_bytes -= job.bytes;
    m_jobs.erase(it);
}

void MiningPoolManager::ForgetLocked(int64_t now_ms, const PoolPayee *asking) {
    // Jobs are kept in the order they were handed out.
    while (!m_jobs.empty() &&
           now_ms - m_jobs.begin()->second.issued_ms > POOL_RECENT_MS) {
        EraseJobLocked(m_jobs.begin());
    }
    while (m_job_bytes > POOL_MAX_JOB_BYTES && !m_job_order.empty()) {
        const std::optional<uint64_t> job =
            asking ? JobWithoutShareLocked(*asking, /*joined=*/true)
                   : std::nullopt;
        EraseJobLocked(m_jobs.find(job.value_or(m_job_order.begin()->second)));
    }
}

void MiningPoolManager::ReorderJobsLocked(const PoolWorker &worker,
                                          int64_t before) {
    if (before == worker.last_share_time_ms) {
        return;
    }
    for (const uint64_t id : worker.jobs) {
        m_job_order.erase({before, id});
        m_job_order.emplace(worker.last_share_time_ms, id);
        if (before == 0) {
            SetIdleJobLocked(worker, id, false);
        }
    }
}

namespace {
double ExpectedHashesForTarget(const uint256 &target) {
    const double target_d = UintToArith256(target).getdouble();
    const double max_256 = std::ldexp(1.0, 256);
    return target_d > 0.0 ? std::max(1.0, max_256 / target_d) : 1.0;
}
} // namespace

void MiningPoolManager::RecordShareWorkLocked(PoolWorker &worker,
                                              const uint256 &job_share_target,
                                              int64_t now_ms) {
    const int64_t period = now_ms / POOL_HASHRATE_PERIOD_MS;
    std::vector<PoolWorker::PeriodWork> &work = worker.recent_work;
    // Measure from here if this is its first share or the clock was set back.
    if (!worker.measured_since_ms || now_ms < *worker.measured_since_ms ||
        (!work.empty() && period < work.back().period)) {
        worker.measured_since_ms = now_ms;
        work.clear();
        return;
    }
    if (work.empty() || work.back().period != period) {
        std::erase_if(work, [&](const PoolWorker::PeriodWork &old) {
            return old.period <= period - POOL_HASHRATE_PERIODS;
        });
        work.push_back({period, 0.0});
    }
    work.back().expected_hashes += ExpectedHashesForTarget(job_share_target);
}

void MiningPoolManager::UpdateVarDiffLocked(PoolWorker &worker,
                                            const uint256 &job_share_target,
                                            const uint256 &network_target,
                                            int64_t now_ms,
                                            const Consensus::Params &params) {
    const int64_t target_ms =
        std::max<int64_t>(100, m_target_spacing_sec * 1000);

    worker.last_share_time_ms = now_ms;

    // If the network target loosened above the worker's share target, raise
    // the worker's target to the network floor so vardiff stays active and
    // SubmitShare never advertises a target tighter than the network target.
    if (UintToArith256(worker.share_target) < UintToArith256(network_target)) {
        worker.share_target = network_target;
        worker.recent_share_intervals_ms.clear();
    }

    // Only retarget on shares mined at the worker's current share target.
    // Late shares against older, easier jobs still earn PPLNS credit via
    // ShareWeight(job.share_target), but must not compound vardiff or skew
    // the inter-share clock for the current target.
    if (job_share_target != worker.share_target) {
        return;
    }

    if (worker.last_vardiff_share_time_ms <= 0) {
        worker.last_vardiff_share_time_ms = now_ms;
        return;
    }

    const int64_t elapsed_ms =
        std::max<int64_t>(1, now_ms - worker.last_vardiff_share_time_ms);
    worker.last_vardiff_share_time_ms = now_ms;

    worker.recent_share_intervals_ms.push_back(elapsed_ms);
    while (worker.recent_share_intervals_ms.size() > 8) {
        worker.recent_share_intervals_ms.pop_front();
    }

    int64_t sum_ms = 0;
    for (int64_t v : worker.recent_share_intervals_ms) {
        sum_ms += v;
    }
    const int64_t avg_ms =
        sum_ms / static_cast<int64_t>(worker.recent_share_intervals_ms.size());

    arith_uint256 bn_target = UintToArith256(worker.share_target);
    const arith_uint256 bn_max_target =
        UintToArith256(GetInitialShareTarget(params));
    // Floor at powLimit >> 6 on regtest so rapid test bursts remain fast to mine.
    // Never tighten past the network target: a block is always a valid share.
    arith_uint256 bn_min_target = UintToArith256(params.powLimit);
    bn_min_target >>= (params.fPowNoRetargeting ? 6 : 32);
    const arith_uint256 bn_network_target = UintToArith256(network_target);
    if (bn_network_target > bn_min_target) {
        bn_min_target = bn_network_target;
    }
    if (bn_min_target == 0) {
        bn_min_target = 1;
    }

    const uint256 previous_target = worker.share_target;
    if (avg_ms < (target_ms * 4) / 5) {
        // Shares arriving faster than target spacing -> tighten target (higher diff).
        // On real networks, allow up to 4x tightening per share on rapid bursts
        // so fast GPUs converge in a few shares rather than tripping HTTP rate
        // limits. Keep the gentler 85% floor on regtest so 0ms test bursts stay
        // fast to mine.
        const int64_t min_factor = params.fPowNoRetargeting ? 85 : 25;
        const int64_t factor_num =
            std::clamp<int64_t>((avg_ms * 100) / target_ms, min_factor, 95);
        bn_target = (bn_target / 100) * static_cast<uint32_t>(factor_num);
        if (bn_target < bn_min_target) {
            bn_target = bn_min_target;
        }
        worker.share_target = ArithToUint256(bn_target);
    } else if (avg_ms > (target_ms * 5) / 4) {
        // Shares arriving slower than target spacing -> loosen target (lower diff)
        const int64_t factor_num =
            std::clamp<int64_t>((avg_ms * 100) / target_ms, 115, 200);
        arith_uint256 next_target =
            (bn_target / 100) * static_cast<uint32_t>(factor_num);
        if (next_target <= bn_target) {
            next_target = bn_target + (bn_target >> 2);
        }
        if (next_target > bn_max_target) {
            next_target = bn_max_target;
        }
        worker.share_target = ArithToUint256(next_target);
    }

    if (worker.share_target != previous_target) {
        worker.recent_share_intervals_ms.clear();
    }
}

double MiningPoolManager::EstimateWorkerHashrateLocked(
    const PoolWorker &worker, int64_t now_ms) const {
    if (worker.recent_work.empty()) {
        return 0.0;
    }
    // A clock set back does not shorten the time the work was done in.
    now_ms = std::max(now_ms,
                      worker.recent_work.back().period * POOL_HASHRATE_PERIOD_MS);
    const int64_t first_period =
        now_ms / POOL_HASHRATE_PERIOD_MS - POOL_HASHRATE_PERIODS + 1;
    double total_hashes = 0.0;
    for (const auto &[period, expected_hashes] : worker.recent_work) {
        if (period >= first_period) {
            total_hashes += expected_hashes;
        }
    }
    const int64_t since_ms = std::max(*worker.measured_since_ms,
                                      first_period * POOL_HASHRATE_PERIOD_MS);
    // Just after the first share a few quick ones would read as any rate.
    const int64_t elapsed_ms = std::max(
        std::max<int64_t>(1000, m_target_spacing_sec * 1000), now_ms - since_ms);
    return (total_hashes * 1000.0) / static_cast<double>(elapsed_ms);
}

double MiningPoolManager::PoolHashrateLocked(int64_t now_ms) {
    if (m_workers.empty()) {
        return 0.0;
    }
    if (!m_hashrate_time_ms || now_ms < *m_hashrate_time_ms ||
        now_ms - *m_hashrate_time_ms >= 1000) {
        m_hashrate = 0.0;
        for (const auto &[_, worker] : m_workers) {
            m_hashrate += EstimateWorkerHashrateLocked(worker, now_ms);
        }
        m_hashrate_time_ms = now_ms;
    }
    return m_hashrate;
}

bool MiningPoolManager::AssembleAgainForMempool(
    std::chrono::microseconds since_built,
    std::chrono::microseconds build_took) {
    // Below this a build costs less than the bookkeeping is worth, and a job
    // is never older than the mempool.
    static constexpr std::chrono::milliseconds CHEAP_BUILD{50};
    static constexpr int BUILD_SHARE{20};
    return build_took < CHEAP_BUILD || since_built >= BUILD_SHARE * build_took;
}

struct MiningPoolManager::AssembledTemplateCache {
    BlockHash tip;
    unsigned int transactions_updated{0};
    std::chrono::steady_clock::time_point built_at;
    std::chrono::microseconds build_took{0};
    ::node::TemplatePolicyState policy;
    std::shared_ptr<const ::node::MiningTemplateSnapshot> tmpl;
};

std::shared_ptr<const ::node::MiningTemplateSnapshot>
MiningPoolManager::AssembledTemplate(const Config &config,
                                     ::node::NodeContext &node,
                                     ChainstateManager &chainman) {
    if (!node.mempool) {
        throw MiningJobRetry();
    }
    const CTxMemPool &mempool = *node.mempool;
    ::node::SnapshotPublisher &publisher =
        node.snapshot_publisher ? *node.snapshot_publisher
                                : ::node::GetGlobalSnapshotPublisher();
    // Before cs_main: the pool's mutex is never held while taking it.
    const CTxOut payout = [&] {
        std::lock_guard<std::mutex> lock(m_mutex);
        return GetFallbackPayoutLocked();
    }();
    LOCK(cs_main);
    Chainstate &chainstate = chainman.ActiveChainstate();
    const CBlockIndex *tip = chainstate.m_chain.Tip();
    if (!tip) {
        throw MiningJobRetry();
    }
    const ::node::TemplatePolicyState policy{
        ::node::TemplatePolicyStateOn(mempool, tip->GetBlockHash())};
    const unsigned int transactions_updated = mempool.GetTransactionsUpdated();
    std::lock_guard<std::mutex> lock(m_assembled_mutex);
    // Kept while the tip and what the host froze are what it was built
    // from: either changing replaces it at once, so a job never holds a
    // transaction that spends an input of a frozen payment. The mempool
    // alone replaces it at once while a build is cheap, and no more often
    // than AssembleAgainForMempool allows once it is not.
    const auto started{std::chrono::steady_clock::now()};
    if (m_assembled && m_assembled->tip == tip->GetBlockHash() &&
        m_assembled->policy == policy &&
        (m_assembled->transactions_updated == transactions_updated ||
         !AssembleAgainForMempool(
             std::chrono::duration_cast<std::chrono::microseconds>(
                 started - m_assembled->built_at),
             m_assembled->build_took))) {
        return m_assembled->tmpl;
    }
    // A pool's coinbase is a version 7 coinbase; the job replaces this one's
    // outputs with its own.
    ::node::BlockAssembler::Options options;
    options.coinbase_version = 7;
    std::unique_ptr<::node::CBlockTemplate> built;
    try {
        built = ::node::BlockAssembler{::node::BlockFitter(config), chainstate,
                                       &mempool, options,
                                       node.avalanche.get()}
                    .CreateNewBlock(payout);
    } catch (const std::runtime_error &) {
        throw MiningJobRetry();
    }
    if (!built) {
        throw MiningJobRetry();
    }
    auto next = std::make_shared<AssembledTemplateCache>();
    next->tip = tip->GetBlockHash();
    next->transactions_updated = transactions_updated;
    next->policy = policy;
    next->built_at = std::chrono::steady_clock::now();
    next->build_took = std::chrono::duration_cast<std::chrono::microseconds>(
        next->built_at - started);
    auto tmpl = std::make_shared<::node::MiningTemplateSnapshot>(
        ::node::MiningTemplateOf(*built, *tip,
                                 publisher.AllocateTemplateId()));
    publisher.RecordMiningTemplate(*tmpl);
    next->tmpl = std::move(tmpl);
    m_assembled = std::move(next);
    return m_assembled->tmpl;
}

UniValue MiningPoolManager::GetMiningJobJSON(const Config &config,
                                             ::node::NodeContext &node,
                                             const std::string &worker_id,
                                             PoolJob *out_job,
                                             PoolWorker *out_worker,
                                             const std::string &message) {
    Operation operation(*this);
    ChainstateManager *chainman_ptr = node.chainman.get();
    if (!chainman_ptr) {
        throw std::runtime_error("ChainstateManager not initialized");
    }
    ChainstateManager &chainman = *chainman_ptr;
    const CChainParams &chainparams = config.GetChainParams();
    const Consensus::Params &consensusParams = chainparams.GetConsensus();

    if (!::node::MayHandOutBlockTemplate(chainparams,
                                         chainman.IsInitialBlockDownload())) {
        throw MiningInitialSync();
    }
    // A worker id that names no payee is refused before any work is done.
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const std::string key = worker_id.empty() ? "default" : worker_id;
        if (!m_workers.count(key)) {
            bool newsletter;
            ResolveWorkerPayoutLocked(key, config, newsletter);
        }
    }

    ::node::SnapshotPublisher &publisher =
        node.snapshot_publisher ? *node.snapshot_publisher
                                : ::node::GetGlobalSnapshotPublisher();

    // Where the template comes from is one rule for the whole node: the
    // block assembler while a Snowstorm host runs, so that a job holds what
    // the host froze, and the published snapshot otherwise.
    std::shared_ptr<const ::node::MiningTemplateSnapshot> assembled;
    std::shared_ptr<const ::node::ChainAndMempoolSnapshot> snap;
    if (::node::AssemblerBuildsTemplates()) {
        assembled = AssembledTemplate(config, node, chainman);
    } else {
        snap = publisher.Load();
        {
            LOCK(cs_main);
            const CBlockIndex *tip = chainman.ActiveTip();
            const BlockHash tip_hash = tip ? tip->GetBlockHash() : BlockHash();
            if (!snap || !snap->chain_valid ||
                snap->chainman_ptr != &chainman ||
                !snap->mining_template.template_valid ||
                snap->best_block_hash != tip_hash) {
                ::node::PublishChainTipSnapshot(chainman, node.mempool.get());
                snap = publisher.Load();
            }
        }

        if (!snap || !snap->chain_valid ||
            !snap->mining_template.template_valid) {
            throw MiningJobRetry();
        }

        // A valid snapshot can still carry a deferred, empty template stub.
        // Materialize this pinned snapshot before reading its selection or
        // reward.
        snap->EnsureMiningTemplate();
    }
    const ::node::MiningTemplateSnapshot &tmpl =
        assembled ? *assembled : snap->mining_template;
    tmpl.EnsureRoots();
    // Who the coinbase pays besides the pool. The lookup may take Avalanche
    // locks, so run it outside both cs_main and the pool mutex.
    const ::node::CoinbasePayees payees = ::node::GetCoinbasePayees(
        node.avalanche.get(), consensusParams, tmpl.prev_block_hash,
        int(tmpl.next_height) - 1);

    const int64_t adjustedTime =
        TicksSinceEpoch<std::chrono::seconds>(GetAdjustedTime());
    int64_t curtime = std::max<int64_t>(tmpl.min_time, adjustedTime);
    const uint32_t nBits = tmpl.nBits;
    // The target the job's blocks must meet. Bits the strict rule does not
    // decode would leave it zero: the request is answered as one to try
    // again, and no job is made.
    lotus::v2::Hash pow_limit_bytes{};
    std::memcpy(pow_limit_bytes.data(), consensusParams.powLimit.begin(), 32);
    lotus::v2::Hash v2_target_bytes{};
    if (!lotus::v2::DecodeTarget(nBits, pow_limit_bytes, v2_target_bytes)) {
        throw MiningJobRetry("The template's bits give no target");
    }
    uint256 network_target;
    std::memcpy(network_target.begin(), v2_target_bytes.data(), 32);

    // The job's payments are worked out from the unpaid shares as the chain
    // has them at the block the job builds on. A block that arrived since
    // the template was taken makes the job one for a chain that has moved.
    if (SyncUnpaid(chainman) != tmpl.prev_block_hash) {
        throw MiningJobRetry();
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    const CTxOut fallback = GetFallbackPayoutLocked();
    const int64_t now_ms =
        TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
    ForgetLocked(now_ms);
    PoolWorker &worker = GetOrCreateWorkerLocked(worker_id, config);

    const Amount blockReward = tmpl.block_reward;

    // The staker and the treasury take their shares first. The pool splits
    // the miner's share between its workers and its operator.
    const ::node::CoinbaseShares shares =
        ::node::SplitCoinbaseClaim(payees, blockReward);
    const Amount minerSlice = shares.miner;

    // The pool's fee is a share of the miners' part of the coinbase. A fee
    // too small for an output to carry stays with the workers.
    const Amount dust = payees.dustLimit;
    Amount operatorCommission =
        OperatorCommission(minerSlice, m_operator_fee_bps);
    if (operatorCommission < dust) {
        operatorCommission = Amount::zero();
    }

    // A pool is a mainnet feature: its coinbase is always a V2 coinbase.
    // It names the pool's salt and the job, so that a job's header is its
    // own: a share is work for that job alone, before a restart or after.
    const uint64_t job_id = m_next_job_id++;
    CMutableTransaction coinbaseTx = ::node::CreateCoinbaseShell(
        7, tmpl.prev_block_hash, int(tmpl.next_height));
    {
        std::vector<uint8_t> tag(16);
        WriteLE64(tag.data(), m_coinbase_salt);
        WriteLE64(tag.data() + 8, job_id);
        ::node::SetCoinbaseScript(
            coinbaseTx, ::node::GetCoinbaseScript(coinbaseTx) << tag);
    }

    // The outputs the coinbase has besides its workers'.
    std::vector<CTxOut> required;
    if (operatorCommission > Amount::zero()) {
        required.push_back(*m_fee_payout);
        required.back().nValue = operatorCommission;
    }
    if (shares.staking > Amount::zero()) {
        required.push_back(V0LeafOutput(shares.staking, *payees.staking));
    }
    for (const CTxOut &out : shares.treasury) {
        required.push_back(V0LeafOutput(out.nValue, out.scriptPubKey));
    }

    // How many workers this coinbase has room for, and whom it pays.
    const auto size_with = [&](const std::vector<CTxOut> &outputs) {
        ::node::SetCoinbaseOutputs(coinbaseTx, outputs);
        return uint64_t(::GetSerializeSize(coinbaseTx));
    };
    const uint64_t worker_output_size =
        size_with({PayeeOutput(PoolPayee{}, Amount::zero())}) - size_with({});
    m_last_job_terms = JobTerms{
        minerSlice - operatorCommission,
        PoolWorkerOutputCapacity(size_with(required), required.size(),
                                 worker_output_size),
        dust};
    if (m_fewest_worker_outputs &&
        m_fewest_worker_outputs->first != tmpl.prev_block_hash) {
        m_fewest_worker_outputs.reset();
    }

    // The workers' outputs come first. A worker reward that cannot be paid
    // (ComputePoolSettlement) is not claimed.
    std::vector<CTxOut> payouts;
    std::vector<PoolWork> work;
    Amount workerReward = Amount::zero();
    const PoolPayee asking_payee =
        PayeeOf(worker.is_newsletter_subscriber ? fallback : worker.payout);
    const auto pay = [&](const JobTerms &terms) {
        payouts.clear();
        workerReward = Amount::zero();
        for (const PoolPayment &payment :
             NextPaymentsLocked(terms, asking_payee, &work)) {
            payouts.push_back(PayeeOutput(payment.payee, payment.amount));
            workerReward += payment.amount;
        }
        payouts.insert(payouts.end(), required.begin(), required.end());
        if (payouts.empty()) {
            // Nothing to pay: a coinbase still needs an output.
            payouts.push_back(
                V0LeafOutput(Amount::zero(), CScript() << OP_RETURN));
        }
        ::node::SetCoinbaseOutputs(coinbaseTx, payouts);
        payouts = coinbaseTx.vout;
    };
    pay(*m_last_job_terms);
    // A worker's message of at most POOL_MAX_MESSAGE_BYTES always goes in:
    // when the payouts leave too little room, the payout rule runs again
    // with the worker outputs there is room for beside the message. Those it
    // leaves out keep their unpaid work for the blocks after.
    std::optional<bool> message_included;
    if (!message.empty()) {
        const auto bytes = MakeUCharSpan(message);
        message_included = bytes.size() <= POOL_MAX_MESSAGE_BYTES &&
                           AppendCoinbaseMessage(coinbaseTx, bytes);
        if (!*message_included && bytes.size() <= POOL_MAX_MESSAGE_BYTES) {
            CMutableTransaction with = coinbaseTx;
            ::node::SetCoinbaseOutputs(with, required);
            JobTerms terms = *m_last_job_terms;
            terms.max_worker_outputs =
                AppendCoinbaseMessage(with, bytes)
                    ? PoolWorkerOutputCapacity(::GetSerializeSize(with),
                                               required.size(),
                                               worker_output_size)
                    : 0;
            if (terms.max_worker_outputs > 0) {
                coinbaseTx = std::move(with);
                pay(terms);
                message_included = true;
                if (!m_fewest_worker_outputs ||
                    terms.max_worker_outputs <
                        m_fewest_worker_outputs->second) {
                    m_fewest_worker_outputs = {tmpl.prev_block_hash,
                                               terms.max_worker_outputs};
                }
            }
        }
    }
    ::node::PadCoinbaseToMinSize(coinbaseTx);
    const uint64_t coinbaseSize = ::GetSerializeSize(coinbaseTx);

    CTransactionRef coinbaseRef = MakeTransactionRef(std::move(coinbaseTx));

    // O(1) Merkle root from cached Subtree A root (2 BLAKE3 hashes)
    const uint256 hashMerkleRoot =
        ComputeV2TxRootFromSubtreeA(*coinbaseRef, tmpl.subtree_a_root);

    // The state root does not depend on the coinbase: its coins enter the
    // UTXO tree with the next block. It is the template's, whoever is paid.
    const uint256 hashStateRoot =
        ComputeV2StateRootFromTemplate(tmpl.v2_base_state, nBits);

    uint64_t non_cb_size = tmpl.non_cb_serialized_size;
    if (non_cb_size == 0 && !tmpl.non_coinbase_txs.empty()) {
        for (const auto &tx : tmpl.non_coinbase_txs) {
            non_cb_size += BlockFramedTxSize(::GetSerializeSize(*tx));
        }
    }
    const uint64_t blocksize = lotus::v2::HEADER_SIZE + BLOCK_TX_COUNT_SIZE +
                               BlockFramedTxSize(coinbaseSize) + non_cb_size;

    CBlockHeader candidate_header;
    candidate_header.hashPrevBlock = tmpl.prev_block_hash;
    candidate_header.nBits = nBits;
    candidate_header.SetBlockTime(static_cast<uint64_t>(curtime));
    candidate_header.nNonce =
        static_cast<uint64_t>(worker.nonce_prefix) << 40;
    candidate_header.nHeaderVersion = tmpl.nHeaderVersion;
    candidate_header.SetSize(blocksize);
    candidate_header.nHeight = static_cast<uint64_t>(tmpl.next_height);
    candidate_header.hashMerkleRoot = hashMerkleRoot;
    candidate_header.hashStateRoot = hashStateRoot;

    const lotus::v2::Hash body_hash_bytes = lotus::v2::BodyHash(
        GetActiveV2ChainId(), candidate_header.ToV2Header());
    uint256 body_hash_u256;
    std::memcpy(body_hash_u256.begin(), body_hash_bytes.data(), 32);

    PoolJob &job_slot = m_jobs[job_id];
    job_slot.job_id = job_id;
    job_slot.template_id = tmpl.template_id;
    job_slot.worker_key = worker.worker_id;
    // Never harder than the network target: a hash that is a block is
    // always a share. Raise the worker's target to the floor as well so
    // vardiff and share replies stay in sync with the issued job.
    if (UintToArith256(worker.share_target) < UintToArith256(network_target)) {
        worker.share_target = network_target;
        worker.recent_share_intervals_ms.clear();
    }
    job_slot.share_target = worker.share_target;
    job_slot.issued_ms = now_ms;
    job_slot.header_134 = candidate_header;
    job_slot.coinbase_tx = coinbaseRef;
    auto &template_txs = m_template_txs[tmpl.subtree_a_root];
    if (!template_txs.txs) {
        template_txs.txs = std::make_shared<const std::vector<CTransactionRef>>(
            tmpl.non_coinbase_txs);
        m_job_bytes += template_txs.txs->size() * sizeof(CTransactionRef);
    }
    ++template_txs.jobs;
    job_slot.template_txs = template_txs.txs;
    job_slot.subtree_a_root = tmpl.subtree_a_root;
    job_slot.body_hash = body_hash_bytes;
    job_slot.parent_id = tmpl.prev_block_hash;
    job_slot.nBits = nBits;
    job_slot.network_target = network_target;
    job_slot.created_time = curtime;
    job_slot.block_size = blocksize;
    job_slot.block_reward = blockReward;
    job_slot.operator_fee_bps = m_operator_fee_bps;
    job_slot.operator_address = m_operator_fee_bps ? m_fee_address : "";
    job_slot.operator_commission = operatorCommission;
    job_slot.worker_reward = workerReward;
    job_slot.work = std::move(work);
    job_slot.block_sealed = false;
    job_slot.bytes = sizeof(PoolJob) + 4 * sizeof(void *) + coinbaseSize +
                     job_slot.work.size() * sizeof(PoolWork) +
                     job_slot.worker_key.size() +
                     POOL_JOB_SHARES * sizeof(job_slot.shares.front());
    m_job_bytes += job_slot.bytes;
    worker.jobs.push_back(job_id);
    m_job_order.emplace(worker.last_share_time_ms, job_id);
    if (worker.last_share_time_ms == 0) {
        SetIdleJobLocked(worker, job_id, true);
    }

    // Only a worker's newest jobs are kept, so that however many workers
    // there are, each keeps the jobs it was handed moments ago.
    const size_t keep = worker.accepted_shares > 0 ? POOL_WORKER_JOBS : 1;
    while (worker.jobs.size() > keep) {
        EraseJobLocked(m_jobs.find(worker.jobs.front()));
    }
    // Then the pool's memory: when it has no room, the job it forgets
    // first may be this one, and then there is none to hand out.
    const PoolPayee asking = PayeeOf(worker.payout);
    ForgetLocked(now_ms, &asking);
    const auto kept = m_jobs.find(job_id);
    if (kept == m_jobs.end()) {
        throw MiningJobRetry("The pool has no room for another job");
    }
    if (out_job) {
        *out_job = kept->second;
    }
    if (out_worker) {
        *out_worker = worker;
    }

    DataStream ss_header{};
    ss_header << candidate_header;
    const std::string header_hex = HexStr(ss_header);

    UniValue coinbase_outputs(UniValue::VARR);
    for (const auto &out : payouts) {
        UniValue out_obj(UniValue::VOBJ);
        out_obj.pushKV("value_sats", int64_t(out.nValue / SATOSHI));
        out_obj.pushKV("script_hex", HexStr(out.scriptPubKey));
        out_obj.pushKV(
            "branch_root",
            uint256(Span<const uint8_t>(out.vBranches.at(0))).GetHex());
        coinbase_outputs.push_back(std::move(out_obj));
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("job_id", strprintf("%llu", static_cast<unsigned long long>(job_id)));
    result.pushKV("job_id_num", job_id);
    result.pushKV("protocol", 1);
    result.pushKV("worker_id", worker.worker_id);
    result.pushKV("height", int64_t(tmpl.next_height));
    result.pushKV("prev_block_hash", tmpl.prev_block_hash.GetHex());
    result.pushKV("header_hex", header_hex);
    result.pushKV("header", header_hex);
    // Miners consume body_hash as raw bytes, unlike the displayed parent ID.
    result.pushKV("body_hash", HexStr(body_hash_bytes));
    result.pushKV("chain_id", HexStr(GetActiveV2ChainId()));
    result.pushKV("bits", strprintf("%08x", nBits));
    result.pushKV("time", static_cast<uint64_t>(curtime));
    result.pushKV("nonce_prefix", static_cast<uint64_t>(worker.nonce_prefix));
    result.pushKV("nonce_prefix_hex",
                  strprintf("%06x", worker.nonce_prefix));
    result.pushKV("share_target", TargetHex(job_slot.share_target));
    result.pushKV("network_target", TargetHex(network_target));
    result.pushKV("target", TargetHex(job_slot.share_target));
    result.pushKV("coinbase_tx_hex", EncodeHexTx(*coinbaseRef));
    result.pushKV("coinbase_outputs", std::move(coinbase_outputs));
    result.pushKV("operator_fee_bps", job_slot.operator_fee_bps);
    result.pushKV("operator_address", job_slot.operator_address);
    result.pushKV("operator_commission_sats", int64_t(operatorCommission / SATOSHI));
    result.pushKV("worker_reward_sats", int64_t(workerReward / SATOSHI));
    if (message_included) {
        result.pushKV("message_included", *message_included);
        result.pushKV("message_max_bytes", uint64_t(POOL_MAX_MESSAGE_BYTES));
    }
    return result;
}

bool MiningPoolManager::AppendCoinbaseMessage(CMutableTransaction &coinbase,
                                              Span<const uint8_t> message) {
    const CScript script =
        ::node::GetCoinbaseScript(coinbase)
        << std::vector<uint8_t>(message.begin(), message.end());
    // A larger coinbase data could not even be serialized.
    if (script.size() > lotus::v2::MAX_COINBASE_DATA_BYTES) {
        return false;
    }
    CMutableTransaction with = coinbase;
    ::node::SetCoinbaseScript(with, script);
    if (::GetSerializeSize(with) > lotus::v2::MAX_COINBASE_BYTES) {
        return false;
    }
    coinbase = std::move(with);
    return true;
}

std::string MiningPoolManager::FormatSSEJobEvent(const UniValue &job_json) {
    return "event: job\ndata: " + job_json.write() + "\n\n";
}

ShareSubmissionResult MiningPoolManager::SubmitShare(
    const Config &config, ::node::NodeContext &node, uint64_t job_id,
    const std::string &worker_id, std::optional<uint64_t> nTime,
    uint64_t nNonce) {
    Operation operation(*this);
    ShareSubmissionResult result;
    const Consensus::Params &consensusParams =
        config.GetChainParams().GetConsensus();
    // Whether this call took the release of the block it found, so that no
    // other thread submits it first and leaves the finder uninformed.
    bool releasing = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const int64_t now_ms =
            TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
        ForgetLocked(now_ms);
        const std::string key = worker_id.empty() ? "default" : worker_id;
        const auto worker_it = m_workers.find(key);
        const auto reject = [&](const char *reason) {
            ++m_total_rejected_shares;
            result.accepted = false;
            result.reason = reason;
            if (worker_it != m_workers.end()) {
                PoolWorker &worker = worker_it->second;
                ++worker.rejected_shares;
                result.share_target = worker.share_target;
                result.accepted_shares = worker.accepted_shares;
                result.rejected_shares = worker.rejected_shares;
            } else {
                result.share_target = m_initial_share_target;
            }
            return result;
        };

        // A share is for a kept job of the worker that sends it, on the tip
        // the pool last saw. A worker that is not kept has no job: nothing
        // is made for it here. A job that has taken all the shares it has
        // room for takes no more, and the miner asks for a new one, with its
        // worker's target as it is now.
        const auto job_it = m_jobs.find(job_id);
        if (job_it == m_jobs.end() || worker_it == m_workers.end() ||
            job_it->second.worker_key != key ||
            job_it->second.parent_id != m_tip ||
            job_it->second.shares.size() >= POOL_JOB_SHARES) {
            return reject("job-not-found");
        }
        PoolJob &job = job_it->second;
        PoolWorker &worker = worker_it->second;

        // Validate 24-bit nonce prefix (accept worker's assigned prefix or unprefixed 0)
        const uint32_t upper24 =
            static_cast<uint32_t>((nNonce >> 40) & 0x00FFFFFFULL);
        if (upper24 != 0 && upper24 != worker.nonce_prefix) {
            return reject("nonce-prefix-mismatch");
        }

        // The time may roll forward from the job's, a little. It is never
        // before it, which is never before the parent's median time past.
        CBlockHeader header = job.header_134;
        const uint64_t job_time = header.GetBlockTime();
        const uint64_t time = nTime.value_or(job_time);
        if (time < job_time || time > job_time + POOL_TIME_ROLL_SEC) {
            return reject("time-out-of-range");
        }
        header.SetBlockTime(time);
        header.nNonce = nNonce;

        const BlockHash pow_hash = header.GetHash();
        result.share_hash = pow_hash;

        // Judged against the target of the job it was found on: the
        // worker's target may have moved since.
        lotus::v2::Hash pow_bytes{};
        std::memcpy(pow_bytes.data(), pow_hash.begin(), 32);
        lotus::v2::Hash share_target_bytes{};
        std::memcpy(share_target_bytes.data(), job.share_target.begin(), 32);
        if (!lotus::v2::MeetsTarget(pow_bytes, share_target_bytes)) {
            return reject("high-hash");
        }

        // A hash is credited once. No other job has this job's header, so
        // its time and nonce are all that tell one share of it from another.
        if (std::find(job.shares.begin(), job.shares.end(),
                      std::pair{time, nNonce}) != job.shares.end()) {
            return reject("duplicate-share");
        }
        job.shares.emplace_back(time, nNonce);

        const uint64_t share_weight =
            ShareWeight(job.share_target, consensusParams.powLimit);
        const double share_diff = double(share_weight) / POOL_SHARE_WEIGHT_UNIT;

        // The share is unpaid work of its payee until a block pays for it.
        // A newsletter subscriber's shares pay the pool's address.
        AddPoolShare(m_unpaid.unpaid, m_unpaid.round,
                     PayeeOf(worker.is_newsletter_subscriber &&
                                     m_fallback_payout
                                 ? *m_fallback_payout
                                 : worker.payout),
                     share_weight);
        m_unpaid_dirty = true;

        ++worker.accepted_shares;
        ++m_total_accepted_shares;
        worker.cumulative_work += share_diff;
        m_total_work += share_diff;

        if (worker.is_newsletter_subscriber) {
            worker.newsletter_credits_usd_cents += 25.0 * share_diff;
        }

        const int64_t last_share = worker.last_share_time_ms;
        RecordShareWorkLocked(worker, job.share_target, now_ms);
        UpdateVarDiffLocked(worker, job.share_target, job.network_target,
                            now_ms, consensusParams);
        ReorderJobsLocked(worker, last_share);
        if (now_ms - m_unpaid_saved_ms >= POOL_UNPAID_SAVE_INTERVAL_MS) {
            SaveUnpaidLocked();
        }

        result.accepted = true;
        result.reason = "accepted";
        result.share_target = worker.share_target;
        result.accepted_shares = worker.accepted_shares;
        result.rejected_shares = worker.rejected_shares;
        result.newsletter_credits_usd_cents =
            worker.newsletter_credits_usd_cents;
        result.subscription_unlocked =
            worker.is_newsletter_subscriber &&
            (worker.newsletter_credits_usd_cents >= 25.0 ||
             worker.accepted_shares > 0);

        // A share that also meets the network target is a block. Whether
        // it can be submitted yet is for ReleaseHeld to say.
        if (!job.block_sealed &&
            CheckProofOfWork(pow_hash, header.nBits, consensusParams)) {
            HeldBlock found;
            *found.block = CBlock(header);
            found.block->vtx.reserve(1 + job.template_txs->size());
            found.block->vtx.push_back(job.coinbase_tx);
            found.block->vtx.insert(found.block->vtx.end(),
                                    job.template_txs->begin(),
                                    job.template_txs->end());
            found.block->m_checked_merkle_root = true;
            found.hash = pow_hash;
            found.work = job.work;
            found.job_id = job.job_id;
            found.worker_key = worker.worker_id;
            HoldBlockLocked(std::move(found));
            releasing = !m_releasing;
            m_releasing = true;
        }
    }

    // Outside m_mutex to avoid lock-order inversion with cs_main.
    if (ReleaseHeld(node, /*sync_queue=*/true, releasing) ==
        result.share_hash) {
        result.block_found = true;
        result.block_hash = result.share_hash;
    }

    return result;
}

void MiningPoolManager::HoldBlockLocked(HeldBlock &&block) {
    if (m_held) {
        const bool same_parent =
            m_held->block->hashPrevBlock == block.block->hashPrevBlock;
        if (same_parent ? !(block.hash < m_held->hash)
                        : block.job_id < m_held->job_id) {
            if (block.saved) m_replaced.push_back(block.hash);
            return;
        }
        if (m_held->saved) m_replaced.push_back(m_held->hash);
    }
    m_held = std::move(block);
}

fs::path MiningPoolManager::HeldPath(const BlockHash &hash) const {
    return m_held_dir / fs::u8path(hash.ToString() + ".dat");
}

void MiningPoolManager::ForgetHeldFile(const BlockHash &hash) const {
    if (!m_held_dir.empty()) DeleteHeldFile(HeldPath(hash));
}

void MiningPoolManager::ReleaseHeldBlock(::node::NodeContext &node) {
    std::optional<Operation> operation;
    try {
        operation.emplace(*this);
    } catch (const std::runtime_error &) {
        // The pool is stopping.
        return;
    }
    if (node.chainman) {
        LOCK(cs_main);
        const CBlockIndex *index = node.chainman->ActiveTip();
        std::lock_guard<std::mutex> lock(m_mutex);
        m_tip = index ? index->GetBlockHash() : BlockHash();
        std::erase_if(m_submitted, [&](const auto &block) {
            if (!index || block.first > index->nHeight - POOL_REORG_DEPTH) {
                return false;
            }
            ForgetHeldFile(block.second);
            return true;
        });
    }
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        ForgetLocked(
            TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now()));
    }
    ReleaseHeld(node, /*sync_queue=*/false);
}

bool MiningPoolManager::HandleHeld(::node::NodeContext &node, HeldBlock &held,
                                   bool sync_queue,
                                   std::optional<BlockHash> &on_chain) {
    ChainstateManager &chainman = *node.chainman;
    const Consensus::Params &consensusParams =
        m_config->GetChainParams().GetConsensus();

    // The node's own rule, at the node's own clock: the target a block
    // on this tip must meet if its header is received now.
    bool allowed = false;
    {
        LOCK(cs_main);
        const CBlockIndex *tip = chainman.ActiveTip();
        if (!tip || tip->GetBlockHash() != held.block->hashPrevBlock) {
            // After a crash the chain can come back lower than it was, and
            // the block waits until the chain has a block of its height.
            if (held.job_id == 0 &&
                (!tip || uint64_t(tip->nHeight) < held.block->nHeight)) {
                return false;
            }
            // Another block took its place, and its shares stay unpaid work
            // for a later block of the pool. Or it is from before a restart
            // and the chain has it.
            LogInfo("The pool drops held block %s: its parent is not the tip\n",
                    held.hash.ToString());
            ForgetHeldFile(held.hash);
            return true;
        }
        const int64_t now = GetTime();
        const auto allowed_at = [&](int64_t time) {
            const auto rtt = GetRTTWorkRequiredForBlock(
                consensusParams, tip, held.block->GetBlockTime(), time);
            return !rtt || CheckProofOfWork(held.hash, *rtt, consensusParams);
        };
        allowed = now >= held.release_time && allowed_at(now);
        if (!allowed && !held.saved) {
            // The target only grows: find the first second that allows the
            // block.
            int64_t before = now, step = 1;
            while (!allowed_at(before + step)) {
                before += step;
                step *= 2;
            }
            while (step > 1) {
                step /= 2;
                if (!allowed_at(before + step)) before += step;
            }
            held.release_time = before + 1;
        }
    }
    if (!allowed) {
        if (!held.saved) {
            AtHeldPoint(HeldPoint::FOUND);
            // If it cannot be saved, which is logged, it is still held.
            if (!m_held_dir.empty()) {
                WritePoolHeldBlock(HeldPath(held.hash),
                                   m_config->GetChainParams().DiskMagic(),
                                   held);
            }
            held.saved = true;
            AtHeldPoint(HeldPoint::SAVED);
        }
        return false;
    }

    {
        // Saved before the block is: the pool then knows the block
        // as its own whenever the chain has it.
        std::lock_guard<std::mutex> lock(m_mutex);
        if (const auto job = m_jobs.find(held.job_id); job != m_jobs.end()) {
            job->second.block_sealed = true;
        }
        // A block from before a crash can have its record already: a
        // second one would take the miners' work twice.
        const auto is_held = [&](const PoolBlockRecord &record) {
            return record.hash == held.hash;
        };
        if (std::ranges::none_of(m_unpaid.applied, is_held) &&
            std::ranges::none_of(m_unpaid.pending, is_held)) {
            m_unpaid.pending.push_back({held.hash, int32_t(held.block->nHeight),
                                        held.work, {}});
            m_unpaid_dirty = true;
            SaveUnpaidLocked();
        }
    }
    AtHeldPoint(HeldPoint::RECORDED);
    const auto verdict = std::make_shared<BlockVerdict>(held.hash);
    ValidationSignals *signals = chainman.m_options.signals;
    if (signals) signals->RegisterSharedValidationInterface(verdict);
    const bool processed = chainman.ProcessNewBlock(
        held.block, /*force_processing=*/true,
        /*min_pow_checked=*/true, nullptr, node.avalanche.get());
    if (signals) signals->UnregisterSharedValidationInterface(verdict);
    const BlockValidationState state = verdict->Get();
    if (sync_queue && chainman.m_options.signals) {
        chainman.m_options.signals->SyncWithValidationInterfaceQueue();
    }
    AtHeldPoint(HeldPoint::SUBMITTED);
    // The pool has found a block when the chain has it. A block the
    // node parked, or that lost to another, is valid and not on the
    // chain: its record stays among the pending ones, which take its
    // work if the chain ever has it and are forgotten once too deep
    // (ReconcilePoolUnpaid).
    // One the node refused before it had it in the block index is given up when
    // a rule says that it can never be valid.
    bool invalid = false;
    bool joined = false;
    {
        LOCK(cs_main);
        const CBlockIndex *pindex =
            chainman.m_blockman.LookupBlockIndex(held.hash);
        if (pindex) {
            invalid = pindex->nStatus.isInvalid();
            joined = chainman.ActiveChain().Contains(pindex);
        } else {
            invalid =
                state.GetResult() ==
                    BlockValidationResult::BLOCK_INVALID_HEADER ||
                state.GetResult() == BlockValidationResult::BLOCK_CONSENSUS;
        }
    }
    SyncUnpaid(chainman);
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (joined) {
            ++m_blocks_found;
            auto it = m_workers.find(held.worker_key);
            if (it != m_workers.end()) {
                ++it->second.blocks_found;
            }
            on_chain = held.hash;
        } else if (invalid &&
                   std::erase_if(m_unpaid.pending,
                                 [&](const PoolBlockRecord &record) {
                                     return record.hash == held.hash;
                                 }) > 0) {
            m_unpaid_dirty = true;
            SaveUnpaidLocked();
        }
    }
    if (!processed && !invalid && !joined) {
        // This can pass: the node could not store the block, its disk being
        // full for example, or its clock is behind the block's time.
        const std::string reason =
            state.IsValid() ? "it could not be connected" : state.ToString();
        if (held.refusals.insert(reason).second) {
            LogError("The pool could not submit block %s and keeps it: %s\n",
                     held.hash.ToString(), reason);
        }
        std::error_code error;
        if (!m_held_dir.empty() &&
            !std::filesystem::exists(HeldPath(held.hash), error)) {
            WritePoolHeldBlock(HeldPath(held.hash),
                               m_config->GetChainParams().DiskMagic(), held);
        }
        held.saved = true;
        held.release_time = GetTime() + held.retry_pause;
        held.retry_pause =
            std::min(2 * held.retry_pause, MAX_HELD_RETRY_PAUSE_SEC);
        return false;
    }
    if (invalid) {
        LogError("The pool drops block %s, which is invalid: %s\n",
                 held.hash.ToString(), state.ToString());
        ForgetHeldFile(held.hash);
    } else if (held.saved) {
        // The node writes its chain to disk only now and then: killed before
        // that, it comes back without the block.
        std::lock_guard<std::mutex> lock(m_mutex);
        m_submitted.emplace_back(held.block->nHeight, held.hash);
    }
    return true;
}

std::optional<BlockHash>
MiningPoolManager::ReleaseHeld(::node::NodeContext &node, bool sync_queue,
                               bool releasing) {
    std::optional<BlockHash> on_chain;
    if (!node.chainman || !m_config) {
        return on_chain;
    }
    // One thread at a time decides, so that a block is submitted once. A block
    // found meanwhile is held, and that thread looks at it before it leaves:
    // the worker that sent it is then told of a share only, so a thread with
    // nothing to do does not become that one.
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!releasing) {
            if (m_releasing || (!m_held && m_restored.empty())) {
                return on_chain;
            }
            m_releasing = true;
        }
    }
    try {
        // One that is submitted can be the parent of the next.
        for (size_t i = 0; i < m_restored.size();) {
            if (HandleHeld(node, m_restored[i], sync_queue, on_chain)) {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_restored.erase(m_restored.begin() + i);
            } else {
                ++i;
            }
        }
        while (true) {
            HeldBlock held;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                if (!m_held) {
                    m_releasing = false;
                    return on_chain;
                }
                held = std::move(*m_held);
                m_held.reset();
            }
            const bool waits = !HandleHeld(node, held, sync_queue, on_chain);
            std::lock_guard<std::mutex> lock(m_mutex);
            if (waits) HoldBlockLocked(std::move(held));
            // One found meanwhile has not been looked at.
            if (m_held && !m_held->saved) continue;
            // The best one is on disk: the others' files can go.
            for (const BlockHash &hash : std::exchange(m_replaced, {})) {
                ForgetHeldFile(hash);
            }
            m_releasing = false;
            return on_chain;
        }
    } catch (...) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_releasing = false;
        throw;
    }
}

UniValue MiningPoolManager::GetPoolInfoJSON() {
    std::lock_guard<std::mutex> lock(m_mutex);
    const int64_t now_ms =
        TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
    ForgetLocked(now_ms);
    const uint64_t active_workers = m_workers.size();
    const double pool_hashrate = PoolHashrateLocked(now_ms);

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("enabled", m_configured && m_enabled && !m_stopping);
    obj.pushKV("payout_ready", m_fallback_payout.has_value());
    obj.pushKV("payout_error", m_payout_error);
    obj.pushKV("pool_address", m_pool_address_arg);
    obj.pushKV("operator_fee_bps", m_operator_fee_bps);
    obj.pushKV("operator_address", m_operator_fee_bps ? m_fee_address : "");
    obj.pushKV("active_operations", static_cast<uint64_t>(m_active_operations));
    obj.pushKV("active_workers", active_workers);
    obj.pushKV("pool_hashrate", pool_hashrate);
    obj.pushKV("blocks_found", m_blocks_found);
    // A block found too soon for the real time target, waiting for it.
    obj.pushKV("block_held", m_held || !m_restored.empty() || m_releasing);
    obj.pushKV("total_accepted_shares", m_total_accepted_shares);
    obj.pushKV("total_rejected_shares", m_total_rejected_shares);
    obj.pushKV("total_work", m_total_work);
    obj.pushKV("unpaid_recipients", uint64_t(m_unpaid.unpaid.work.size()));
    // Weights can pass 2^53: a decimal string, for clients that read JSON
    // numbers as doubles.
    obj.pushKV("unpaid_weight", util::ToString(m_unpaid.unpaid.weight));
    obj.pushKV("payout_round", uint64_t(m_unpaid.round));
    obj.pushKV("target_spacing_sec", m_target_spacing_sec);
    return obj;
}

UniValue MiningPoolManager::GetWorkerStatsJSON(const std::string &worker_id) {
    std::lock_guard<std::mutex> lock(m_mutex);
    const int64_t now_ms =
        TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
    ForgetLocked(now_ms);
    const uint64_t active_workers = m_workers.size();
    const double pool_hashrate = PoolHashrateLocked(now_ms);

    // The payee's unpaid work, whether a block found now would pay it, and
    // how much: the payout rule on the unpaid shares as they are, on the
    // terms of the last job. A job on the same tip whose message left room
    // for fewer payouts may be the one that finds the block: the payee is
    // paid next only if it is paid on both terms, at least the smaller.
    const auto push_unpaid = [&](UniValue &obj, const PoolPayee &payee) {
        uint64_t weight = 0;
        if (const auto it = m_unpaid.unpaid.work.find(payee);
            it != m_unpaid.unpaid.work.end()) {
            for (const auto &[round, round_weight] : it->second) {
                weight += round_weight;
            }
        }
        obj.pushKV("unpaid_weight", util::ToString(weight));
        if (!m_last_job_terms || !m_fallback_payout) {
            return;
        }
        const auto payment_on = [&](const JobTerms &terms) {
            for (const PoolPayment &payment :
                 NextPaymentsLocked(terms, payee)) {
                if (payment.payee == payee) {
                    return payment.amount;
                }
            }
            return Amount::zero();
        };
        Amount expected = payment_on(*m_last_job_terms);
        if (m_fewest_worker_outputs) {
            JobTerms terms = *m_last_job_terms;
            terms.max_worker_outputs = m_fewest_worker_outputs->second;
            expected = std::min(expected, payment_on(terms));
        }
        obj.pushKV("paid_next_block", expected > Amount::zero());
        obj.pushKV("expected_payment_sats", int64_t(expected / SATOSHI));
    };

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("active_workers", active_workers);
    obj.pushKV("pool_hashrate", pool_hashrate);
    obj.pushKV("blocks_found", m_blocks_found);
    obj.pushKV("unpaid_recipients", uint64_t(m_unpaid.unpaid.work.size()));

    const std::string key = worker_id.empty() ? "default" : worker_id;
    auto it = m_workers.find(key);
    if (it == m_workers.end()) {
        const bool is_sub = (key.rfind("sub:", 0) == 0);
        obj.pushKV("worker_id", key);
        obj.pushKV("nonce_prefix", uint64_t(0));
        obj.pushKV("share_target", TargetHex(m_initial_share_target));
        obj.pushKV("accepted_shares", uint64_t(0));
        obj.pushKV("rejected_shares", uint64_t(0));
        obj.pushKV("worker_blocks_found", uint64_t(0));
        obj.pushKV("cumulative_work", 0.0);
        obj.pushKV("estimated_hashrate", 0.0);
        obj.pushKV("is_newsletter_subscriber", is_sub);
        obj.pushKV("newsletter_credits_usd_cents", 0.0);
        obj.pushKV("subscription_unlocked", false);
        if (m_config) try {
            bool newsletter;
            push_unpaid(obj, PayeeOf(ResolveWorkerPayoutLocked(
                                       key, *m_config, newsletter)));
        } catch (const std::exception &) {
            // The worker id names no payee.
        }
        return obj;
    }

    const PoolWorker &w = it->second;
    const double est_hashrate = EstimateWorkerHashrateLocked(w, now_ms);
    const bool unlocked =
        w.is_newsletter_subscriber &&
        (w.newsletter_credits_usd_cents >= 25.0 || w.accepted_shares > 0);

    obj.pushKV("worker_id", w.worker_id);
    obj.pushKV("nonce_prefix", static_cast<uint64_t>(w.nonce_prefix));
    obj.pushKV("nonce_prefix_hex", strprintf("%06x", w.nonce_prefix));
    obj.pushKV("share_target", TargetHex(w.share_target));
    obj.pushKV("accepted_shares", w.accepted_shares);
    obj.pushKV("rejected_shares", w.rejected_shares);
    obj.pushKV("worker_blocks_found", w.blocks_found);
    obj.pushKV("cumulative_work", w.cumulative_work);
    obj.pushKV("estimated_hashrate", est_hashrate);
    obj.pushKV("is_newsletter_subscriber", w.is_newsletter_subscriber);
    obj.pushKV("newsletter_credits_usd_cents", w.newsletter_credits_usd_cents);
    obj.pushKV("subscription_unlocked", unlocked);
    if (!w.is_newsletter_subscriber || m_fallback_payout) {
        push_unpaid(obj, PayeeOf(w.is_newsletter_subscriber
                                           ? *m_fallback_payout
                                           : w.payout));
    }
    return obj;
}

} // namespace lotus::v2::node

namespace node {
std::shared_ptr<MiningPoolManager> GetMiningPool(const NodeContext &node) {
    return std::atomic_load(&node.mining_pool);
}

fs::path PoolUnpaidPath(const ArgsManager &args) {
    return args.GetDataDirNet() / "pool_unpaid_shares.dat";
}

std::shared_ptr<MiningPoolManager> ConfigureMiningPool(const NodeContext &node,
                                                       const Config &config) {
    // GUI/P2P-only nodes do not run the pool.
    if (!node.args || !node.args->GetBoolArg("-server", false) ||
        !node.args->GetBoolArg("-miningpool",
                               lotus::v2::node::DEFAULT_MINING_POOL_ENABLED))
        return nullptr;
    auto pool = std::make_shared<MiningPoolManager>();
    pool->Configure(*node.args, config, PoolUnpaidPath(*node.args));
    return pool;
}

void StartMiningPool(NodeContext &node,
                     std::shared_ptr<MiningPoolManager> pool) {
    if (!pool) return;
    if (node::GetMiningPool(node))
        throw std::logic_error("Mining pool already started");
    std::atomic_store(&node.mining_pool, std::move(pool));
    // The real time target changes by the second: a held block is looked at
    // as often.
    GetMiningPool(node)->StartReleasing(node);
}

void InterruptMiningPool(NodeContext &node) {
    if (auto pool = node::GetMiningPool(node)) pool->Interrupt();
}

void StopMiningPool(NodeContext &node) {
    if (auto pool = std::atomic_exchange(&node.mining_pool,
                                         std::shared_ptr<MiningPoolManager>{}))
        pool->Stop();
}
} // namespace node
