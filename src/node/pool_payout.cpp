// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/pool_payout.h>

#include <arith_uint256.h>
#include <consensus/consensus.h>
#include <hash.h>
#include <logging.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/transaction.h>
#include <random.h>
#include <streams.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/fs_helpers.h>

#include <algorithm>
#include <stdexcept>
#include <string>
#include <tuple>

namespace lotus::v2::node {

const int POOL_REORG_DEPTH = COINBASE_MATURITY;
const uint32_t POOL_UNPAID_FILE_VERSION = 1;
const uint32_t POOL_HELD_BLOCK_FILE_VERSION = 1;

size_t PoolWorkerOutputCapacity(uint64_t base_size, size_t required_count,
                                uint64_t output_size) {
    // The output count is one byte in base_size and three from 253 outputs.
    const uint64_t fixed = base_size + 2;
    if (output_size == 0 || fixed >= MAX_COINBASE_BYTES ||
        required_count >= MAX_TX_OUTPUTS) {
        return 0;
    }
    return size_t(std::min<uint64_t>((MAX_COINBASE_BYTES - fixed) / output_size,
                                     MAX_TX_OUTPUTS - required_count));
}

namespace {

/** floor(a * b / c) */
uint64_t MulDiv(uint64_t a, uint64_t b, uint64_t c) {
    arith_uint256 scaled{a};
    scaled *= arith_uint256{b};
    scaled /= arith_uint256{c};
    return scaled.GetLow64();
}

/** One recipient's unpaid work. */
struct Holder {
    const PoolPayee *payee;
    const std::map<uint32_t, uint64_t> *rounds;
    uint64_t weight;
    //! How much of it the block pays for.
    uint64_t paid{0};
};

uint64_t TotalWeight(const std::map<uint32_t, uint64_t> &rounds) {
    uint64_t total = 0;
    for (const auto &[round, weight] : rounds) {
        total += weight;
    }
    return total;
}

} // namespace

void AddPoolShare(PoolUnpaid &unpaid, uint32_t round, const PoolPayee &payee,
                  uint64_t weight) {
    if (weight == 0) {
        return;
    }
    if (weight >= POOL_UNPAID_MAX_WEIGHT - unpaid.weight) {
        return;
    }

    auto it = unpaid.work.find(payee);
    if (it == unpaid.work.end()) {
        if (unpaid.work.size() >= POOL_UNPAID_MAX_PAYEES) {
            // The least unpaid work: of equal weights the newest, then the
            // highest payee.
            auto least = unpaid.work.end();
            uint64_t least_weight = 0;
            for (auto holder = unpaid.work.begin(); holder != unpaid.work.end();
                 ++holder) {
                const uint64_t holder_weight = TotalWeight(holder->second);
                if (least == unpaid.work.end() || holder_weight < least_weight ||
                    (holder_weight == least_weight &&
                     holder->second.begin()->first >=
                         least->second.begin()->first)) {
                    least = holder;
                    least_weight = holder_weight;
                }
            }
            if (weight <= least_weight) {
                return;
            }
            unpaid.weight -= least_weight;
            unpaid.work.erase(least);
        }
        it = unpaid.work.emplace(payee, std::map<uint32_t, uint64_t>{}).first;
    }
    auto &rounds = it->second;
    if (!rounds.contains(round) &&
        rounds.size() >= POOL_UNPAID_ROUNDS_PER_PAYEE) {
        round = rounds.rbegin()->first;
    }
    rounds[round] += weight;
    unpaid.weight += weight;
}

PoolSettlement ComputePoolSettlement(const PoolUnpaid &unpaid, uint32_t round,
                                     Amount reward, size_t max_outputs,
                                     Amount dust) {
    PoolSettlement settlement;
    if (reward <= Amount::zero() || reward < dust || max_outputs == 0) {
        return settlement;
    }
    const uint64_t reward_atoms = uint64_t(reward / SATOSHI);
    const uint64_t dust_atoms =
        dust > Amount::zero() ? uint64_t(dust / SATOSHI) : 0;

    // Everyone with unpaid work, the most first.
    std::vector<Holder> line;
    line.reserve(unpaid.work.size());
    for (const auto &[payee, rounds] : unpaid.work) {
        if (!rounds.empty()) {
            line.push_back({&payee, &rounds, TotalWeight(rounds)});
        }
    }
    std::sort(line.begin(), line.end(), [](const Holder &a, const Holder &b) {
        return std::tie(b.weight, a.rounds->begin()->first, *a.payee) <
               std::tie(a.weight, b.rounds->begin()->first, *b.payee);
    });

    // As many of them as fit. One whose payment would be dust is paid for all
    // its work, and leaves if that is dust too. The reward is worth a dust
    // limit for each output, so the most work paid always stays.
    const size_t outputs = std::min<uint64_t>(
        max_outputs, reward_atoms / std::max<uint64_t>(dust_atoms, 1));
    std::vector<Holder *> paid;
    for (Holder &holder : line) {
        if (paid.size() == outputs) {
            break;
        }
        holder.paid = holder.weight / POOL_PAYOUT_DIVISOR +
                      (holder.weight % POOL_PAYOUT_DIVISOR != 0);
        paid.push_back(&holder);
    }
    uint64_t paid_weight{0};
    const auto is_dust = [&](uint64_t weight) {
        return arith_uint256{weight} * arith_uint256{reward_atoms} <
               arith_uint256{dust_atoms} * arith_uint256{paid_weight};
    };
    for (bool changed = true; changed;) {
        changed = false;
        paid_weight = 0;
        for (const Holder *holder : paid) {
            paid_weight += holder->paid;
        }
        for (Holder *holder : paid) {
            if (is_dust(holder->paid)) {
                changed = true;
                holder->paid = holder->paid < holder->weight ? holder->weight : 0;
            }
        }
        std::erase_if(paid,
                      [](const Holder *holder) { return holder->paid == 0; });
    }
    if (paid.empty()) {
        return settlement;
    }

    // The expired work of those with less than dust is dropped.
    for (const Holder &holder : line) {
        if (holder.paid > 0 || !is_dust(holder.weight)) {
            continue;
        }
        for (const auto &[work_round, weight] : *holder.rounds) {
            if (round > work_round &&
                round - work_round > POOL_UNPAID_EXPIRY_ROUNDS) {
                settlement.dropped.push_back({*holder.payee, work_round, weight});
            }
        }
    }

    std::sort(paid.begin(), paid.end(), [](const Holder *a, const Holder *b) {
        return *a->payee < *b->payee;
    });
    uint64_t paid_atoms = 0;
    size_t most = 0;
    for (size_t i = 0; i < paid.size(); ++i) {
        const Holder &holder = *paid[i];
        const uint64_t atoms = MulDiv(reward_atoms, holder.paid, paid_weight);
        settlement.payments.push_back(
            {*holder.payee, int64_t(atoms) * SATOSHI});
        paid_atoms += atoms;
        if (holder.paid > paid[most]->paid) {
            most = i;
        }
        // Its oldest work.
        uint64_t left = holder.paid;
        for (auto it = holder.rounds->begin(); left > 0; ++it) {
            const uint64_t weight = std::min(it->second, left);
            settlement.paid.push_back({*holder.payee, it->first, weight});
            left -= weight;
        }
    }
    settlement.payments[most].amount +=
        int64_t(reward_atoms - paid_atoms) * SATOSHI;
    std::sort(settlement.dropped.begin(), settlement.dropped.end(),
              [](const PoolWork &a, const PoolWork &b) {
                  return std::tie(a.payee, a.round) < std::tie(b.payee, b.round);
              });
    return settlement;
}

std::vector<PoolWork> TakePoolWork(PoolUnpaid &unpaid,
                                   const std::vector<PoolWork> &work) {
    std::vector<PoolWork> taken;
    for (const PoolWork &item : work) {
        const auto holder = unpaid.work.find(item.payee);
        if (holder == unpaid.work.end()) {
            continue;
        }
        const auto entry = holder->second.find(item.round);
        if (entry == holder->second.end()) {
            continue;
        }
        const uint64_t weight = std::min(entry->second, item.weight);
        taken.push_back({item.payee, item.round, weight});
        unpaid.weight -= weight;
        entry->second -= weight;
        if (entry->second == 0) {
            holder->second.erase(entry);
        }
        if (holder->second.empty()) {
            unpaid.work.erase(holder);
        }
    }
    return taken;
}

void RestorePoolWork(PoolUnpaid &unpaid, const std::vector<PoolWork> &taken) {
    for (const PoolWork &item : taken) {
        if (item.weight == 0 ||
            item.weight >= POOL_UNPAID_MAX_WEIGHT - unpaid.weight) {
            continue;
        }
        unpaid.work[item.payee][item.round] += item.weight;
        unpaid.weight += item.weight;
    }
}

bool ReconcilePoolUnpaid(PoolUnpaidState &state,
                         const std::function<bool(const BlockHash &)> &on_chain,
                         int tip_height) {
    bool changed = false;

    // The pool's blocks on the chain, lowest first.
    std::vector<std::pair<int32_t, BlockHash>> chain;
    for (const auto *records : {&state.applied, &state.pending}) {
        for (const PoolBlockRecord &record : *records) {
            if (on_chain(record.hash)) {
                chain.emplace_back(record.height, record.hash);
            }
        }
    }
    std::sort(chain.begin(), chain.end());

    // Keep what the state and the chain agree on, put back the rest from
    // the top, then enter the chain's blocks from there.
    size_t agreed = 0;
    while (agreed < state.applied.size() && agreed < chain.size() &&
           state.applied[agreed].hash == chain[agreed].second) {
        ++agreed;
    }
    while (state.applied.size() > agreed) {
        PoolBlockRecord record = std::move(state.applied.back());
        state.applied.pop_back();
        RestorePoolWork(state.unpaid, record.taken);
        record.taken.clear();
        state.pending.push_back(std::move(record));
        changed = true;
    }
    for (size_t i = agreed; i < chain.size(); ++i) {
        const auto it = std::find_if(state.pending.begin(), state.pending.end(),
                                     [&](const PoolBlockRecord &record) {
                                         return record.hash == chain[i].second;
                                     });
        // Every record of `chain` is in applied or pending, and none of the
        // applied ones past `agreed` is left, so it is found. Were it not,
        // there is no record to enter.
        if (it == state.pending.end()) {
            continue;
        }
        PoolBlockRecord record = std::move(*it);
        state.pending.erase(it);
        record.taken = TakePoolWork(state.unpaid, record.work);
        ++state.round;
        state.applied.push_back(std::move(record));
        changed = true;
    }

    const auto too_deep = [&](const PoolBlockRecord &record) {
        return record.height <= tip_height - POOL_REORG_DEPTH;
    };
    for (auto *records : {&state.applied, &state.pending}) {
        const size_t before = records->size();
        std::erase_if(*records, too_deep);
        changed |= records->size() != before;
    }
    return changed;
}

namespace {
//! Replace the file: written beside it, flushed, renamed over it.
template <typename T>
bool WritePoolFile(const fs::path &path,
                   const CMessageHeader::MessageMagic &magic, uint32_t version,
                   const T &content) {
    const fs::path temp =
        path + fs::PathFromString(strprintf(
                   ".%04x", FastRandomContext().rand<uint16_t>()));
    const auto fail = [&](AutoFile &file, const std::string &why) {
        file.fclose();
        std::error_code ignored;
        fs::remove(temp, ignored);
        LogError("The pool's file %s was not saved: %s\n",
                 fs::PathToString(path), why);
        return false;
    };
    AutoFile file{fsbridge::fopen(temp, "wb")};
    if (file.IsNull()) {
        return fail(file, "cannot open " + fs::PathToString(temp));
    }
    try {
        HashedSourceWriter hasher{file};
        hasher << magic << version << content;
        file << hasher.GetHash();
    } catch (const std::exception &e) {
        return fail(file, e.what());
    }
    if (!FileCommit(file.Get())) {
        return fail(file, "cannot flush " + fs::PathToString(temp));
    }
    file.fclose();
    if (!RenameOver(temp, path)) {
        return fail(file, "cannot rename " + fs::PathToString(temp));
    }
    DirectoryCommit(path.parent_path());
    return true;
}

//! Whether there is a file, now read into `content`. Throws, saying why, on
//! one that cannot be used.
template <typename T>
bool ReadPoolFile(const fs::path &path,
                  const CMessageHeader::MessageMagic &magic, uint32_t version,
                  T &content) {
    AutoFile file{fsbridge::fopen(path, "rb")};
    if (file.IsNull()) {
        if (fs::exists(path)) {
            throw std::runtime_error("it cannot be opened");
        }
        return false;
    }
    HashVerifier verifier{file};
    CMessageHeader::MessageMagic file_magic;
    verifier >> file_magic;
    if (file_magic != magic) {
        throw std::runtime_error("it is for another network");
    }
    uint32_t file_version;
    verifier >> file_version;
    if (file_version != version) {
        throw std::runtime_error(
            strprintf("it has version %u and this node reads version %u",
                      file_version, version));
    }
    verifier >> content;
    uint256 checksum;
    file >> checksum;
    if (checksum != verifier.GetHash()) {
        throw std::runtime_error("its checksum does not match");
    }
    return true;
}
} // namespace

bool WritePoolUnpaid(const fs::path &path,
                     const CMessageHeader::MessageMagic &magic,
                     const PoolUnpaidState &state) {
    return WritePoolFile(path, magic, POOL_UNPAID_FILE_VERSION, state);
}

std::optional<PoolUnpaidState>
ReadPoolUnpaid(const fs::path &path,
               const CMessageHeader::MessageMagic &magic) {
    try {
        PoolUnpaidState state;
        if (!ReadPoolFile(path, magic, POOL_UNPAID_FILE_VERSION, state)) {
            return std::nullopt;
        }
        return state;
    } catch (const std::exception &e) {
        throw std::runtime_error(strprintf(
            "Cannot use the file of unpaid pool shares %s: %s. It records "
            "the work the pool has not paid for; restore it, or move it "
            "away to start with no unpaid shares.",
            fs::PathToString(path), e.what()));
    }
}

bool WritePoolHeldBlock(const fs::path &path,
                        const CMessageHeader::MessageMagic &magic,
                        const PoolHeldBlock &held) {
    return WritePoolFile(path, magic, POOL_HELD_BLOCK_FILE_VERSION, held);
}

std::optional<PoolHeldBlock>
ReadPoolHeldBlock(const fs::path &path,
                  const CMessageHeader::MessageMagic &magic) {
    try {
        PoolHeldBlock held;
        if (!ReadPoolFile(path, magic, POOL_HELD_BLOCK_FILE_VERSION, held)) {
            return std::nullopt;
        }
        return held;
    } catch (const std::exception &e) {
        LogError("Ignoring the pool's file of a held block %s: %s. A block "
                 "it held is lost; the pool starts without it.\n",
                 fs::PathToString(path), e.what());
        return std::nullopt;
    }
}

} // namespace lotus::v2::node
