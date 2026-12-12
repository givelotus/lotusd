// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/pool_ledger.h>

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

namespace lotus::v2::node {

const int POOL_LEDGER_REORG_DEPTH = COINBASE_MATURITY;
const uint32_t POOL_LEDGER_FILE_VERSION = 1;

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

/** floor(amount * part / whole), for part <= whole. */
Amount Proportion(Amount amount, uint64_t part, uint64_t whole) {
    arith_uint256 scaled{uint64_t(amount / SATOSHI)};
    scaled *= arith_uint256{part};
    scaled /= arith_uint256{whole};
    return int64_t(scaled.GetLow64()) * SATOSHI;
}

struct Row {
    PoolPayee payee;
    Amount credit{Amount::zero()};
    //! The carried balance and this block's credit.
    Amount balance{Amount::zero()};
    int32_t since{0};
    Amount paid{Amount::zero()};
    //! Among the candidates, how many are owed more.
    size_t owed_rank{0};
};

} // namespace

PoolSettlement ComputePoolSettlement(const PoolLedger &ledger,
                                     const PoolWindow &window, Amount reward,
                                     size_t max_outputs, Amount dust,
                                     int32_t height) {
    uint64_t total_weight = 0;
    for (const auto &[payee, weight] : window) {
        total_weight += weight;
    }
    if (reward <= Amount::zero() || reward < dust || max_outputs == 0 ||
        total_weight == 0) {
        return {};
    }

    // Every payee of the ledger or the window, ordered by payee.
    std::vector<Row> rows;
    rows.reserve(ledger.size() + window.size());
    {
        auto entry = ledger.begin();
        auto share = window.begin();
        while (entry != ledger.end() || share != window.end()) {
            Row row;
            const bool has_entry =
                entry != ledger.end() &&
                (share == window.end() || entry->first <= share->first);
            const bool has_share =
                share != window.end() &&
                (entry == ledger.end() || share->first <= entry->first);
            row.payee = has_entry ? entry->first : share->first;
            row.since = has_entry ? entry->second.since : height;
            if (has_entry) {
                row.balance = entry->second.balance;
                ++entry;
            }
            if (has_share) {
                row.credit = Proportion(reward, share->second, total_weight);
                ++share;
            }
            rows.push_back(row);
        }
    }

    // Credit. The leftover atoms go to the greatest weight; the same payee
    // has the greatest credit.
    Row *greatest = nullptr;
    {
        uint64_t greatest_weight = 0;
        Amount credited = Amount::zero();
        auto share = window.begin();
        for (Row &row : rows) {
            if (share == window.end() || share->first != row.payee) {
                continue;
            }
            if (share->second > greatest_weight) {
                greatest_weight = share->second;
                greatest = &row;
            }
            credited += row.credit;
            ++share;
        }
        greatest->credit += reward - credited;
    }
    for (Row &row : rows) {
        row.balance += row.credit;
    }

    // Candidates, longest waiting first.
    std::vector<Row *> waiting;
    for (Row &row : rows) {
        if (row.balance >= dust) {
            waiting.push_back(&row);
        }
    }
    const auto waited_longer = [](const Row *a, const Row *b) {
        return a->since != b->since ? a->since < b->since
                                    : a->payee < b->payee;
    };
    std::sort(waiting.begin(), waiting.end(), waited_longer);

    // Payees.
    std::vector<Row *> payees;
    if (waiting.size() <= max_outputs) {
        payees = waiting;
    } else {
        std::vector<Row *> owed_most = waiting;
        std::sort(owed_most.begin(), owed_most.end(),
                  [&](const Row *a, const Row *b) {
                      return a->balance != b->balance ? a->balance > b->balance
                                                      : waited_longer(a, b);
                  });
        for (size_t i = 0; i < owed_most.size(); ++i) {
            owed_most[i]->owed_rank = i;
        }
        // `by_size` payees are those owed the most; the rest are those that
        // waited longest.
        for (size_t by_size = 0;; ++by_size) {
            payees.assign(owed_most.begin(), owed_most.begin() + by_size);
            Amount owed = Amount::zero();
            for (const Row *row : payees) {
                owed += row->balance;
            }
            for (Row *row : waiting) {
                if (payees.size() == max_outputs) {
                    break;
                }
                if (row->owed_rank >= by_size) {
                    payees.push_back(row);
                    owed += row->balance;
                }
            }
            if (owed >= reward || by_size + 1 >= max_outputs) {
                break;
            }
        }
        std::sort(payees.begin(), payees.end(), waited_longer);
    }

    // Payment.
    Amount unpaid = reward;
    std::vector<Row *> paid;
    for (Row *row : payees) {
        if (row->balance <= unpaid) {
            row->paid = row->balance;
        } else if (unpaid >= dust) {
            row->paid = unpaid;
        } else {
            break;
        }
        unpaid -= row->paid;
        paid.push_back(row);
        if (unpaid == Amount::zero()) {
            break;
        }
    }

    // Paid ahead.
    if (unpaid > Amount::zero()) {
        std::vector<Row *> ahead;
        Amount ahead_credit = Amount::zero();
        for (Row *row : paid) {
            if (row->credit > Amount::zero()) {
                ahead.push_back(row);
                ahead_credit += row->credit;
            }
        }
        if (ahead.empty()) {
            // `greatest` is not paid, or it would be in `ahead`: it needs
            // an output of at least the dust limit.
            if (!paid.empty()) {
                Row *last = paid.back();
                const Amount short_of_dust =
                    std::max(dust - unpaid, Amount::zero());
                if (paid.size() == max_outputs ||
                    last->paid - short_of_dust < dust) {
                    unpaid += last->paid;
                    last->paid = Amount::zero();
                    paid.pop_back();
                } else {
                    last->paid -= short_of_dust;
                    unpaid += short_of_dust;
                }
            }
            ahead.push_back(greatest);
            ahead_credit = greatest->credit;
        }
        Row *most = ahead.front();
        Amount shared = Amount::zero();
        for (Row *row : ahead) {
            const Amount part =
                Proportion(unpaid, uint64_t(row->credit / SATOSHI),
                           uint64_t(ahead_credit / SATOSHI));
            row->paid += part;
            shared += part;
            if (row->credit > most->credit ||
                (row->credit == most->credit && row->payee < most->payee)) {
                most = row;
            }
        }
        most->paid += unpaid - shared;
    }

    PoolSettlement settlement;
    for (const Row &row : rows) {
        if (row.credit != Amount::zero() || row.paid != Amount::zero()) {
            settlement.push_back({row.payee, row.credit, row.paid});
        }
    }
    return settlement;
}

PoolLedgerUndo ApplyPoolSettlement(PoolLedger &ledger,
                                   const PoolSettlement &settlement,
                                   int32_t height) {
    PoolLedgerUndo undo;
    undo.reserve(settlement.size());
    for (const PoolSettlementItem &item : settlement) {
        auto it = ledger.find(item.payee);
        if (it == ledger.end()) {
            undo.push_back({item.payee, false, {}});
            it = ledger.emplace(item.payee, PoolLedgerEntry{Amount::zero(), height})
                     .first;
        } else {
            undo.push_back({item.payee, true, it->second});
        }
        it->second.balance += item.credit - item.paid;
        if (item.paid > Amount::zero()) {
            it->second.since = height + 1;
        }
        if (it->second.balance == Amount::zero()) {
            ledger.erase(it);
        }
    }
    return undo;
}

void UndoPoolSettlement(PoolLedger &ledger, const PoolLedgerUndo &undo) {
    for (const PoolLedgerUndoItem &item : undo) {
        if (item.existed) {
            ledger[item.payee] = item.before;
        } else {
            ledger.erase(item.payee);
        }
    }
}

bool ReconcilePoolLedger(PoolLedgerState &state,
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

    // Keep what the ledger and the chain agree on, take back the rest from
    // the top, then enter the chain's blocks from there.
    size_t agreed = 0;
    while (agreed < state.applied.size() && agreed < chain.size() &&
           state.applied[agreed].hash == chain[agreed].second) {
        ++agreed;
    }
    while (state.applied.size() > agreed) {
        PoolBlockRecord record = std::move(state.applied.back());
        state.applied.pop_back();
        UndoPoolSettlement(state.ledger, record.undo);
        record.undo.clear();
        state.pending.push_back(std::move(record));
        changed = true;
    }
    for (size_t i = agreed; i < chain.size(); ++i) {
        const auto it = std::find_if(state.pending.begin(), state.pending.end(),
                                     [&](const PoolBlockRecord &record) {
                                         return record.hash == chain[i].second;
                                     });
        PoolBlockRecord record = std::move(*it);
        state.pending.erase(it);
        record.undo =
            ApplyPoolSettlement(state.ledger, record.settlement, record.height);
        state.applied.push_back(std::move(record));
        changed = true;
    }

    const auto too_deep = [&](const PoolBlockRecord &record) {
        return record.height <= tip_height - POOL_LEDGER_REORG_DEPTH;
    };
    for (auto *records : {&state.applied, &state.pending}) {
        const size_t before = records->size();
        std::erase_if(*records, too_deep);
        changed |= records->size() != before;
    }
    return changed;
}

bool WritePoolLedger(const fs::path &path,
                     const CMessageHeader::MessageMagic &magic,
                     const PoolLedgerState &state) {
    const fs::path temp = path + fs::PathFromString(strprintf(
                                     ".%04x", FastRandomContext().rand<uint16_t>()));
    const auto fail = [&](AutoFile &file, const std::string &why) {
        file.fclose();
        fs::remove(temp);
        LogError("Pool ledger not saved to %s: %s\n", fs::PathToString(path),
                 why);
        return false;
    };
    AutoFile file{fsbridge::fopen(temp, "wb")};
    if (file.IsNull()) {
        return fail(file, "cannot open " + fs::PathToString(temp));
    }
    try {
        HashedSourceWriter hasher{file};
        hasher << magic << POOL_LEDGER_FILE_VERSION << state;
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
    return true;
}

std::optional<PoolLedgerState>
ReadPoolLedger(const fs::path &path,
               const CMessageHeader::MessageMagic &magic) {
    AutoFile file{fsbridge::fopen(path, "rb")};
    if (file.IsNull()) {
        if (fs::exists(path)) {
            throw std::runtime_error(strprintf(
                "Cannot open the pool ledger %s", fs::PathToString(path)));
        }
        return std::nullopt;
    }
    try {
        HashVerifier verifier{file};
        CMessageHeader::MessageMagic file_magic;
        verifier >> file_magic;
        if (file_magic != magic) {
            throw std::runtime_error("it is for another network");
        }
        uint32_t version;
        verifier >> version;
        if (version != POOL_LEDGER_FILE_VERSION) {
            throw std::runtime_error(strprintf(
                "it has version %u and this node reads version %u", version,
                POOL_LEDGER_FILE_VERSION));
        }
        PoolLedgerState state;
        verifier >> state;
        uint256 checksum;
        file >> checksum;
        if (checksum != verifier.GetHash()) {
            throw std::runtime_error("its checksum does not match");
        }
        return state;
    } catch (const std::exception &e) {
        throw std::runtime_error(strprintf(
            "Cannot use the pool ledger %s: %s. It records what the pool "
            "owes its workers; restore it, or move it away to start with "
            "an empty ledger.",
            fs::PathToString(path), e.what()));
    }
}

} // namespace lotus::v2::node
